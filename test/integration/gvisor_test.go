package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/terminal"
	"github.com/blechschmidt/pallium/test/services"
)

// The following tests run programs on gVisor instead of on the kernel of the host. What is the same in both cases, such as the
// rules for the file system, has its tests elsewhere.

func init() {
	// This takes the place of runsc. A file says what it does, because it does not get any environment variables.
	reexec.RegisterName(gvisor.Program, func([]string) int {
		content, _ := os.ReadFile("/gvisor/" + gvisor.CompanionDirectory + "/instruction")
		if path, isWait := strings.CutPrefix(string(content), "wait "); isWait {
			os.WriteFile("/guest"+path, nil, 0o600)
			time.Sleep(time.Hour)
		}
		fmt.Println("output")
		fmt.Fprintln(os.Stderr, "the reason \x1b[31m")
		return 5
	})
}

// hostScript returns a command that runs a script of bash outside of any session. In it, the function "guest" starts a program in
// the session of the profile with this name.
func hostScript(script string) *exec.Cmd {
	return exec.Command("bash", "-c", `guest() { pallium --loglevel ERROR exec guest "$@"; }; `+script)
}

// hostKernel returns the version of the kernel that the host runs.
func hostKernel(t *testing.T) string {
	t.Helper()
	version, err := os.ReadFile("/proc/version")
	if err != nil {
		t.Fatal(err)
	}
	return string(version)
}

// TestGVisor covers everything that depends on gVisor in a session with a virtual user.
func TestGVisor(t *testing.T) {
	check := newSessionCheck(t)
	home := virtualUser(t, "guest") + "/home"
	directory := t.TempDir()
	t.Chdir(directory)
	writeFile(t, "shared/file", "shared")
	addProfile(t, "guest", fmt.Sprintf(`{
		"sandbox": {"gvisor": true, "virtuser": "guest", "paths": {"bind": [["/shared", "%s/shared"]]}},
		"run": {"command": "echo $((1 + 1)); pwd; echo ready; exec sleep 1204"}
	}`, directory))
	f := startWaiting(t, "guest")
	expectText(t, f.text(), "2\n/home/guest\nready\n")

	t.Run("kernel", func(t *testing.T) {
		if log := execIn(t, "guest", "dmesg"); !strings.Contains(log, "Starting gVisor") {
			t.Errorf("got the log of another kernel: %s", log)
		}
		if version := execIn(t, "guest", "cat /proc/version"); version == hostKernel(t) {
			t.Errorf("the programs run on the kernel of the host: %s", version)
		}
		// The kernel of the host does not know the programs.
		if programs := execIn(t, "guest", "ps -e -o args="); !strings.Contains(programs, "\nsleep 1204\n") {
			t.Errorf("got the processes %s", programs)
		}
		if out, err := exec.Command("pgrep", "--full", "^sleep 1204").Output(); err == nil {
			t.Errorf("the host runs the program itself, as the process %s", out)
		}
	})
	t.Run("exec", func(t *testing.T) { testGuestPrograms(t) })
	t.Run("files", func(t *testing.T) { testGuestFiles(t) })
	t.Run("terminal", func(t *testing.T) { testGuestTerminal(t) })
	t.Run("identity", func(t *testing.T) { testGuestIdentity(t, home) })
	t.Run("isolation", func(t *testing.T) { testGuestIsolation(t) })
	t.Run("network", func(t *testing.T) {
		expectText(t, execIn(t, "guest", "ip -o addr show dev lo | grep -o 'inet [0-9.]*'; hostname; cat /etc/hostname"), "inet 127.0.0.1\npallium\npallium\n")
		if os.Getuid() != 0 { // Root would use a raw socket, which is not possible.
			execIn(t, "guest", "ping -c 1 -W 20 127.0.0.1")
		}
		// Two programs can talk to each other.
		server := startPallium(t, "exec", "guest", "python3", "-c", "import socket; s = socket.create_server(('127.0.0.1', 8080)); print('ready', flush=True); c, a = s.accept(); "+
			"c.sendall(b'hello ' + c.recv(5))")
		server.waitForText("ready")
		expectText(t, execIn(t, "guest", "bash -c 'exec 3<> /dev/tcp/127.0.0.1/8080; printf guest >&3; cat <&3'"), "hello guest")
		if status := server.wait(); status != 0 {
			t.Errorf("the server has ended with the status %d", status)
		}
	})
	t.Run("sockets", func(t *testing.T) {
		// The rules for the file system also determine which services of the host the programs can use, and the other way round.
		serve(t, "shared/host", "from the host")
		expectText(t, execIn(t, "guest", "curl --silent --show-error --unix-socket /shared/host http://host"), "from the host")
		server := startPallium(t, "exec", "guest", "python3", "-c", "import socket; s = socket.socket(socket.AF_UNIX); s.bind('/shared/guest'); s.listen(); "+
			"print('ready', flush=True); c, a = s.accept(); c.sendall(b'from the guest')")
		server.waitForText("ready")
		conn, err := net.Dial("unix", "shared/guest")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if answer, err := io.ReadAll(conn); err != nil || string(answer) != "from the guest" {
			t.Errorf("got %q (%v)", answer, err)
		}
		server.wait()
	})
	t.Run("transfer", func(t *testing.T) { // the test test_mv of the Python version
		writeFile(t, "hello.txt", "Hello World")
		succeeds(t, "mv", "hello.txt", "--to", "guest", "/home/guest/hello.txt")
		expectMissing(t, "hello.txt")
		expectText(t, execIn(t, "guest", "cat hello.txt; stat --format ' %U' hello.txt; echo new > new.txt"), "Hello World guest\n")
		succeeds(t, "mv", "--from", "guest", "/home/guest/hello.txt", "hello.txt")
		succeeds(t, "cp", "--from", "guest", "/home/guest/new.txt", "new.txt")
		checkFile(t, "hello.txt", "Hello World")
		checkFile(t, "new.txt", "new\n")
		expectText(t, execIn(t, "guest", "ls hello.txt 2> /dev/null || echo missing"), "missing\n")
		// These files only exist in the session.
		succeeds(t, "cp", "new.txt", "--to", "guest", "/tmp/file")
		expectText(t, execIn(t, "guest", "cat /tmp/file"), "new\n")
	})
	t.Run("end", func(t *testing.T) {
		// Programs have time to finish their work. This one does not start any other process for it, which can take long here.
		program := startPallium(t, "exec", "guest", "python3", "-c", `import os, signal, time
def finish(*_):
    time.sleep(0.5)
    with open("/shared/finished", "w") as file:
        file.write("finished\n")
    os._exit(7)
signal.signal(signal.SIGTERM, finish)
print("ready", flush=True)
while True:
    time.sleep(60)`)
		program.waitForText("ready")
		ignorant := startPallium(t, "exec", "guest", "sh", "-c", "trap '' TERM HUP; echo ready; while true; do sleep 1; done")
		ignorant.waitForText("ready")
		busy := startUnread(t)
		start := time.Now()
		f.end()
		if waited := time.Since(start); waited > 9*time.Second { // Without an orderly end, it takes 11 seconds.
			t.Errorf("the session has ended only after %v", waited)
		}
		if status := busy.wait(); status != 128+int(unix.SIGTERM) && status != 128+int(unix.SIGKILL) {
			t.Errorf("got the status %d of the program that still writes: %s", status, busy.text())
		}
		if status := program.wait(); status != 7 {
			t.Errorf("got the status %d", status)
		}
		if status := ignorant.wait(); status != 137 {
			t.Errorf("got the status %d of the program that ignores the signal", status)
		}
		checkFile(t, "shared/finished", "finished\n")
	})
	f.end()
	check.nothingRemains()
}

// testGuestPrograms starts further programs in a session.
func testGuestPrograms(t *testing.T) {
	pallium(t, "exec", "guest", "printf", "[%s]", "a b", "", "--", "*", "\xff").expect(t, 0, "[a b][][--][*][\xff]", "")
	cmd := palliumCommand("exec", "guest", "sh", "-c", `echo "$VARIABLE,$HOME,$USER"; pwd; cat; echo error >&2; exit 9`)
	cmd.Env = append(os.Environ(), "VARIABLE=a  b\xff")
	runCommand(t, cmd, "input").expect(t, 9, "a  b\xff,/home/guest,guest\n/home/guest\ninput", "error\n")
	cmd = palliumCommand("shell", "guest")
	cmd.Env = append(os.Environ(), "SHELL=/bin/sh")
	runCommand(t, cmd, "whoami; umask; exit 5").expect(t, 5, "guest\n"+runCommand(t, exec.Command("sh", "-c", "umask"), "").stdout, "")

	t.Run("errors", func(t *testing.T) {
		pallium(t, "exec", "guest", "sh", "-c", "kill -KILL $$").expect(t, 137, "", "")
		pallium(t, "exec", "guest", "nonexistent-program").expect(t, 1, "", "Error: cannot start nonexistent-program: search in PATH: no such file or directory\n")
		pallium(t, "exec", "guest", "/shared").expect(t, 1, "", "Error: cannot start /shared: exec /shared: is a directory\n")
		writeFile(t, "shared/program", "#!/nonexistent/interpreter\n")
		if err := os.Chmod("shared/program", 0o755); err != nil {
			t.Fatal(err)
		}
		pallium(t, "exec", "guest", "/shared/program").expect(t, 1, "",
			"Error: cannot start /shared/program: its interpreter or dynamic linker is missing: no such file or directory\n")
	})
	t.Run("concurrent", func(t *testing.T) {
		var group sync.WaitGroup
		for i := range 6 {
			group.Go(func() {
				got := runCommand(t, palliumCommand("exec", "guest", "sh", "-c", fmt.Sprintf("cat; echo %d; exit %[1]d", i)), "input")
				if want := (outcome{i, fmt.Sprintf("input%d\n", i), ""}); got != want {
					t.Errorf("got %+v, want %+v", got, want)
				}
			})
		}
		group.Wait()
	})
	t.Run("signal", func(t *testing.T) {
		f := startPallium(t, "exec", "guest", "sh", "-c", "trap 'echo interrupted; exit 3' INT; echo ready; while true; do sleep 0.1; done")
		f.waitForText("ready")
		f.signal(syscall.SIGINT)
		if status := f.wait(); status != 3 || f.text() != "ready\ninterrupted\n" {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
		expectText(t, execIn(t, "guest", "pgrep --count --full 'while tru[e]' || true"), "0\n")
		busy := startUnread(t)
		busy.signal(syscall.SIGTERM)
		if status := busy.wait(); status != 128+int(unix.SIGTERM) || busy.text() != "" {
			t.Errorf("got the status %d and the message %q of a program whose output nobody reads", status, busy.text())
		}
	})
	t.Run("background", func(t *testing.T) {
		// A program can outlive the one that has started it. The init process collects it.
		expectText(t, execIn(t, "guest", "(sleep 1; echo later > /shared/later) > /dev/null 2>&1 & echo started"), "started\n")
		eventually(t, func() error {
			if content, err := os.ReadFile("shared/later"); err != nil || string(content) != "later\n" {
				return fmt.Errorf("got %q (%v)", content, err)
			}
			return nil
		})
		eventually(t, func() error {
			if processes := execIn(t, "guest", "ps -e -o stat=,comm= | grep '^Z' || true"); processes != "" {
				return fmt.Errorf("these processes have not been collected: %s", processes)
			}
			return nil
		})
	})
}

// testGuestFiles checks the standard files of programs, which gVisor would use in another way than the kernel of the host, and
// files that programs share with the host.
func testGuestFiles(t *testing.T) {
	writeFile(t, "lines", "1\n2\n3\n4\n")
	for _, test := range []struct{ name, script, want string }{
		// Another program continues where the first one has stopped.
		{"position", `{ read -r first; guest head -n 1; read -r third; echo "$first$third"; cat; } < lines`, "2\n13\n4\n"},
		{"order", `{ echo 0; guest sh -c 'echo 1; echo 2 >&2; echo 3'; echo 4; } > output 2>&1; cat output`, "0\n1\n2\n3\n4\n"},
		{"append", `echo 0 > output; guest echo 1 >> output; guest echo 2 >> output; cat output`, "0\n1\n2\n"},
		{"closed pipe", `guest yes | head -n 1; echo "${PIPESTATUS[*]}"`, "y\n141 0\n"},
		{"rest of a pipe", `printf '1\n2\n' | { guest sh -c 'read -r line; echo $line'; cat; }`, "1\n2\n"},
		{"background", `guest sh -c '(sleep 1; echo later) & echo now' | cat`, "now\nlater\n"},
		{"no files", `guest sh -c 'cat; echo hidden; echo hidden >&2; exit 3' < /dev/null > /dev/null 2>&1; echo $?`, "3\n"},
		{"inherited files", `guest sh -c 'ls /proc/self/fd | wc -l' 5< lines 6> output`, "4\n"},
		// The files do not change in any way. runsc would make the user of the program their owner.
		{"owner", `state() { stat --format '%U %G %z' lines output; }; : > output; before=$(state); sleep 0.1
			guest true < lines >> output 2>&1; echo $?; [ "$(state)" = "$before" ] || { echo "$before"; state; }`, "0\n"},
	} {
		if got := runCommand(t, hostScript(test.script), ""); got != (outcome{0, test.want, ""}) {
			t.Errorf("%s: got %+v, want the output %q", test.name, got, test.want)
		}
	}
	input := strings.Repeat("\x00\x01\x03\x04\r\n\xff", 100_000)
	runCommand(t, palliumCommand("exec", "guest", "cat"), input).expect(t, 0, input, "")

	// If a server starts a script, the same connection is often the input and output of all programs. Here, the other side is slow.
	own, file := socketPair(t)
	server := startProcess(t, hostScript(`guest sh -c 'head -c 5000000 /dev/zero; read -r line; echo "got $line"'; guest true; read -r line; echo "then $line"; cat`),
		func(cmd *exec.Cmd) { cmd.Stdin, cmd.Stdout = file, file })
	file.Close()
	own.SetDeadline(time.Now().Add(waitTime))
	io.CopyN(io.Discard, own, 1)
	time.Sleep(300 * time.Millisecond) // By then, there is no space any more.
	if n, err := io.CopyN(io.Discard, own, 5_000_000-1); err != nil {
		t.Errorf("got %d bytes: %v", n, err)
	}
	io.WriteString(own, "line\nnext line\n")
	time.Sleep(300 * time.Millisecond)
	io.WriteString(own, "last line\n")
	own.CloseWrite()
	if rest, err := io.ReadAll(own); err != nil || string(rest) != "got line\nthen next line\nlast line\n" {
		t.Errorf("got the rest %q (%v)", rest, err)
	}
	if status := server.wait(); status != 0 {
		t.Errorf("got the status %d and the messages %q", status, server.text())
	}

	// Both sides see changes at once.
	expectText(t, execIn(t, "guest", "cat /shared/file; echo from the guest > /shared/new; mv /shared/new /shared/moved"), "shared")
	checkFile(t, "shared/moved", "from the guest\n")
	writeFile(t, "shared/file", "changed on the host")
	if err := os.Remove("shared/moved"); err != nil {
		t.Fatal(err)
	}
	expectText(t, execIn(t, "guest", "cat /shared/file; test -e /shared/moved || echo ' removed'"), "changed on the host removed\n")
}

// startUnread starts a program that writes to a connection until nothing more fits into it, because nobody reads the output.
func startUnread(t *testing.T) *frontEnd {
	t.Helper()
	own, output := socketPair(t)
	f := startProcess(t, palliumCommand("exec", "guest", "yes"), func(cmd *exec.Cmd) { cmd.Stdout = output })
	output.Close()
	conn, err := own.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	last := 0
	eventually(t, func() error {
		time.Sleep(500 * time.Millisecond)
		before := last
		if err := conn.Control(func(fd uintptr) { last, err = unix.IoctlGetInt(int(fd), unix.TIOCINQ) }); err != nil {
			t.Fatal(err)
		}
		if err != nil || last == 0 || last != before {
			return fmt.Errorf("the program still writes: %d bytes (%v), %s", last, err, f.text())
		}
		return nil
	})
	return f
}

// socketPair returns both ends of a connection. The second one is for another process.
func socketPair(t *testing.T) (own *net.UnixConn, other *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	first := os.NewFile(uintptr(fds[0]), "own end")
	defer first.Close()
	other = os.NewFile(uintptr(fds[1]), "other end")
	t.Cleanup(func() { other.Close() })
	conn, err := net.FileConn(first)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.(*net.UnixConn), other
}

// testGuestTerminal uses programs on gVisor interactively.
func testGuestTerminal(t *testing.T) {
	u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
	cmd := palliumCommand("exec", "guest", "bash", "--norc", "--noprofile", "-i")
	f := startProcess(t, cmd, u.use)
	// The quotes keep the user from seeing the prompt already when they enter the command. They wait for the prompt each time,
	// because Ctrl+C takes a moment on gVisor, and the program could still read what follows.
	run := func(command, want string) {
		t.Helper()
		u.enter(command + "\r")
		u.expect(want)
	}
	const prompt = "prompt> "
	run("HISTFILE=; PS1='pro''mpt> '", prompt) // Without the first part, bash would leave a file behind.
	run("echo \"size $(stty size)\"", "size 31 99\r\n"+prompt)
	run("echo open-$((1 + 1)) > /dev/tty", "open-2\r\n"+prompt)
	// The size changes together with that of the window, and the user can stop a program, continue it, and end it. The program
	// waits without starting others, which could miss a signal. While bash prepares its prompt, it can undo a new size.
	run("sh -c 'trap \"echo changed \\$(stty size)\" WINCH; trap \"echo continued-$((1 + 1))\" CONT; echo waiting-$((1 + 1)); while ! read -r line; do :; done'", "waiting-2")
	if err := terminal.SetSize(u.controller, terminal.Size{Rows: 40, Columns: 120}); err != nil {
		t.Fatal(err)
	}
	u.expect("changed 40 120")
	u.enter("\x1a")
	u.expect("Stopped")
	u.expect(prompt)
	run("jobs | wc -l | tr 1 x", "x\r\n"+prompt)
	run("fg", "continued-2")
	u.enter("\x03")
	u.expect(prompt)
	run("echo status-$?", "status-130\r\n"+prompt)
	u.enter("exit 4\r")
	if status := f.wait(); status != 4 {
		t.Errorf("got the status %d", status)
	}

	// Without a shell in between, the program ends.
	u = newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
	f = startProcess(t, palliumCommand("exec", "guest", "sh", "-c", "test -t 0 && test -t 1 && test -t 2 && read line && echo got-$line; exec sleep 1205"), u.use)
	u.enter("input\r")
	u.expect("got-input")
	u.enter("\x03")
	if status := f.wait(); status != 130 {
		t.Errorf("got the status %d after Ctrl+C", status)
	}
}

// testGuestIdentity checks who runs programs on gVisor.
func testGuestIdentity(t *testing.T, home string) {
	uid, gid := os.Getuid(), os.Getgid()
	expectText(t, execIn(t, "guest", "whoami; id --user; id --group; echo ~guest; cat /etc/passwd /etc/group; grep NoNewPrivs /proc/self/status | tr -s '\\t' ' '"),
		fmt.Sprintf("guest\n%d\n%d\n/home/guest\nguest:x:%[1]d:%d::/home/guest:/bin/bash\nguest:x:%[2]d:\nNoNewPrivs: 1\n", uid, gid))
	if uid != 0 {
		expectText(t, execIn(t, "guest", "tr -s ' ' < /proc/self/uid_map; tr -s ' ' < /proc/self/gid_map; grep -E 'Cap(Inh|Prm|Eff|Amb)' /proc/self/status | tr -s '\\t' ' '"),
			fmt.Sprintf(" %d 0 1\n %d 0 1\nCapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapAmb: 0000000000000000\n", uid, gid))
		// The wrapper of the program has a single capability, with which it can give the program the ID of the user.
		expectText(t, execIn(t, "guest", "grep -E 'Cap(Prm|Eff|Bnd)|NoNewPrivs' /proc/$PPID/status | tr -s '\\t' ' '"),
			fmt.Sprintf("CapPrm: %016x\nCapEff: %016[1]x\nCapBnd: %016[1]x\nNoNewPrivs: 1\n", uint64(1)<<unix.CAP_SETFCAP))
	}
	// New files belong to the user, on both sides.
	expectText(t, execIn(t, "guest", "echo x > created; stat --format '%U %G %a' created . /tmp; ls -A"),
		"guest guest 644\nguest guest 700\nguest guest 1777\n.bash_logout\n.bashrc\n.profile\ncreated\n")
	expectFile(t, home+"/created", "x\n", 0o644)
	if owner := ownerOfFile(t, home+"/created"); owner != uid {
		t.Errorf("a new file belongs to the user %d", owner)
	}
}

// testGuestIsolation checks that programs cannot change the sandbox, or leave it.
func testGuestIsolation(t *testing.T) {
	secret := fmt.Sprintf("/dev/shm/pallium-test-gvisor-%d", os.Getuid())
	writeFile(t, secret, "secret")
	t.Cleanup(func() { os.Remove(secret) })
	// Nothing of this is visible, not even the files of gVisor itself. The processes are the init process, the command of the
	// profile, its wrapper, the shell, and the wrapper of the shell.
	script := fmt.Sprintf(`for path in %s %s /home/tester /root /guest /bundle /state /gvisor /run/user /dev/sda /dev/kvm /proc/1/root/guest /proc/$$/root/state; do
			if [ -e $path ]; then echo $path; fi
		done
		ls -A /run /home /dev/shm; set -- /proc/[0-9]*; echo $#; tr '\0' ' ' < /proc/1/cmdline; echo; mount | grep -c ' on /guest' || true`, secret, palliumDirs(t).VirtualUsers())
	expectText(t, execIn(t, "guest", script), "/dev/shm:\n\n/home:\nguest\n\n/run:\n5\npallium internal guest-init \n0\n")
	if os.Getuid() == 0 {
		// Root on gVisor has no power over the kernel of the host. Even without the file systems of gVisor, those of the host do not
		// appear. The new mount namespace leaves them to the other programs.
		expectText(t, execIn(t, "guest", "unshare --mount sh -ec 'umount /dev/pts /dev /sys /proc; ls -A /dev /sys /proc; mkdir /tmp/x; mount -t tmpfs x /tmp/x'; hostname changed; hostname"),
			"/dev:\n\n/proc:\n\n/sys:\nchanged\n")
		execIn(t, "guest", "hostname pallium")
		pallium(t, "exec", "guest", "python3", "-S", "-c", `import socket
for family in socket.AF_INET, socket.AF_INET6, socket.AF_PACKET:
    try:
        socket.socket(family, socket.SOCK_RAW, 1)
    except OSError as error:
        print(error.strerror)`).expect(t, 0, strings.Repeat("Operation not permitted\n", 3), "")
		if name, err := os.Hostname(); err != nil || name == "changed" {
			t.Errorf("the host has the name %q (%v)", name, err)
		}
		return
	}

	commands := []string{
		"umount /tmp", "umount --lazy /home/guest", "umount /proc", "mount -t tmpfs x /mnt", "hostname changed", "ip link set lo down", "ip address add 192.0.2.1/32 dev lo",
		"chroot / true", "mknod /tmp/device b 8 0", "chown 1 /tmp", "nsenter --target 1 --mount true", "nsenter --target 1 --user true", "ls /proc/1/root/", "ls /proc/1/cwd/",
		"ls /proc/1/fd/0", "cat /proc/1/environ", "cat /proc/1/mem", "cat /proc/1/maps", "cp /bin/true /proc/1/exe", "echo 0 > /proc/1/uid_map", "sudo --non-interactive true",
		"cat /etc/shadow", "unshare --mount true", "unshare --net true", "unshare --user --map-root-user --mount umount /tmp", "unshare --user --map-root-user --mount umount /proc",
		"unshare --user --map-root-user hostname changed", "unshare --user --map-root-user ip link set lo down", "touch /usr/changed", "touch /etc/shadow", "kill -KILL 1",
	}
	for some := range slices.Chunk(commands, 8) { // Programs start slowly on gVisor.
		var script strings.Builder
		for _, command := range some {
			fmt.Fprintf(&script, "if (%s) > /dev/null 2>&1; then echo %q; fi\n", command, command)
		}
		expectText(t, execIn(t, "guest", script.String()+"hostname"), "pallium\n") // Successful commands would appear in the output.
	}
	expectText(t, execIn(t, "guest", "whoami; ls /home; ls -A /proc | grep -c version"), "guest\nguest\n1\n") // All this has had no effect.
}

// TestGVisorSandbox combines gVisor with the other properties of the sandbox.
func TestGVisorSandbox(t *testing.T) {
	directory := t.TempDir()
	t.Chdir(directory)

	t.Run("only gvisor", func(t *testing.T) { // the test test_gvisor of the Python version
		entries, err := exec.Command("ls", "-A", "/").Output()
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, "file", "of the host")
		log, files, _ := strings.Cut(inSandbox(t, `{"gvisor": true}`, "dmesg; echo =; ls -A /; cat file; echo changed > file"), "=\n")
		if !strings.Contains(log, "Starting gVisor") {
			t.Errorf("got the log of another kernel: %s", log)
		}
		expectText(t, files, string(entries)+"of the host")
		checkFile(t, "file", "changed\n")
	})
	t.Run("shell_command", func(t *testing.T) {
		for command, want := range map[string]outcome{
			`"echo 'a  b' | tr a-z A-Z; exit 3"`:      {3, "A  B\n", ""},
			`["printf", "[%s]", "a  b", "$HOME", ""]`: {0, "[a  b][$HOME][]", ""},
		} {
			profile := addProfile(t, "command", `{"sandbox": {"gvisor": true}, "run": {"command": `+command+`}}`)
			if got := pallium(t, "run", profile); got != want {
				t.Errorf("%s: got %+v, want %+v", command, got, want)
			}
		}
	})
	t.Run("paths", func(t *testing.T) {
		writeFile(t, "tree/visible", "visible")
		writeFile(t, "tree/secret/file", "secret")
		writeFile(t, "tree/key", "secret")
		writeFile(t, "single", "single")
		sandbox := fmt.Sprintf(`{"gvisor": true, "paths": {
			"whitelist": ["%s/tree"], "blacklist": ["%[1]s/tree/secret", "%[1]s/tree/k*", "/usr/share"], "bind": [["/data", "tree"], ["/new/file", "single"]],
			"fsmount": [["/scratch", "tmpfs"]]
		}}`, directory)
		denied := "denied\n"
		if os.Getuid() == 0 {
			denied = "" // Root can open the file, but it is empty.
		}
		expectText(t, inSandbox(t, sandbox, `cd `+directory+`; ls -A . tree; cat tree/visible /data/visible /new/file; echo; cat tree/key 2> /dev/null || echo denied
			find tree/secret /usr/share -mindepth 1 2> /dev/null || true; echo x > /scratch/file; cat /scratch/file; echo changed > /new/file; id --user`),
			".:\ntree\n\ntree:\nkey\nsecret\nvisible\nvisiblevisiblesingle\n"+denied+"x\n"+strconv.Itoa(os.Getuid())+"\n")
		checkFile(t, "single", "changed\n")
		expectText(t, inSandbox(t, `{"gvisor": true, "paths": {"mode": "base", "whitelist": ["/usr", "/bin", "/lib", "/lib64"]}}`, "ls -A / | tr '\\n' ' '; echo x > /dev/null; ls -A /tmp; pwd"),
			"bin dev lib lib64 proc sys tmp usr /\n")
	})
	t.Run("excluded files", func(t *testing.T) {
		// Root has no power over the mounts either, because the programs run on another kernel.
		directory, _ := excludedFiles(t)
		sandbox := fmt.Sprintf(`{"gvisor": true, "paths": {"whitelist": ["%s/tree"], "blacklist": ["%[1]s/tree/key", "%[1]s/tree/hidden", "%[1]s/tree/a/b/secret"]}}`, directory)
		script := "cd " + directory + `/tree; for file in key hidden a/b/secret a/b a; do
				if mv $file $file.new 2> /dev/null; then echo renamed $file; fi; if rm -rf $file 2> /dev/null; then echo removed $file; fi
			done; mv link moved; ls -A . a/b`
		expectText(t, inSandbox(t, sandbox, script), ".:\na\nhidden\nkey\nmoved\nvisible\n\na/b:\nsecret\n")
		for _, name := range []string{"key", "a/b/secret", "hidden/file"} {
			checkFile(t, directory+"/tree/"+name, name)
		}
	})
	t.Run("temporary user", func(t *testing.T) {
		expectText(t, inSandbox(t, `{"gvisor": true, "virtuser": "$tmp", "hostname": "computer"}`, "whoami; pwd; ls -A; echo x > file; cat file; hostname; cat /etc/hostname"),
			"tmp\n/home/tmp\n.bash_logout\n.bashrc\n.profile\nx\ncomputer\ncomputer\n")
	})
	t.Run("unpriv_user_ns", func(t *testing.T) {
		pallium(t, "exec", `{"sandbox": {"gvisor": true, "unpriv_user_ns": false}}`, "sh", "-c", "dmesg | grep -c 'Starting gVisor'; unshare --user true").expect(t, 1, "1\n",
			"unshare: unshare failed: Operation not permitted\n")
	})
	t.Run("workdir", func(t *testing.T) {
		pallium(t, "exec", `{"sandbox": {"gvisor": true, "paths": {}, "workdir": "/usr/bin"}}`, "pwd").expect(t, 0, "/usr/bin\n", "")
		pallium(t, "exec", `{"sandbox": {"gvisor": true, "workdir": "/nonexistent"}}`, "pwd").expect(t, 1, "",
			"Error: cannot change to the working directory /nonexistent: no such file or directory\n")
	})
	t.Run("namespace", func(t *testing.T) {
		addProfile(t, "two-hops", strings.Replace(twoHops, "{", `{"sandbox": {"gvisor": true}, `, 1))
		f := startWaiting(t, "two-hops")
		defer f.end()
		host := hostKernel(t)
		for index, isHost := range map[string]bool{"0": true, "-2": true, "1": false, "-1": false} {
			if got := pallium(t, "exec", "--namespace", index, "two-hops", "cat", "/proc/version"); got.status != 0 || (got.stdout == host) != isHost {
				t.Errorf("got %+v in the namespaces %s", got, index)
			}
		}
	})
	t.Run("warning", func(t *testing.T) {
		got := runCommand(t, exec.Command("pallium", "exec", `{"sandbox": {"gvisor": true, "paths": {"whitelist": ["/dev/video*", "/dev/null"]}}}`, "true"), "")
		if got.status != 0 || !strings.Contains(got.stderr, "The rules for these paths have no effect") || !strings.Contains(got.stderr, "/dev/video*") ||
			strings.Contains(got.stderr, "/dev/null") || strings.Contains(got.stderr, "run as root") != (os.Getuid() == 0) {
			t.Errorf("got %+v", got)
		}
	})
}

// TestGVisorUser runs programs on gVisor as another user of the system.
func TestGVisorUser(t *testing.T) {
	if os.Getuid() != 0 {
		t.Fatal("this test requires root privileges")
	}
	user := tester(t)
	directory := t.TempDir()
	if err := errors.Join(os.Chmod(filepath.Dir(directory), 0o755), os.Chmod(directory, 0o755)); err != nil {
		t.Fatal(err)
	}
	writeFile(t, directory+"/secret", "secret")
	writeFile(t, directory+"/own/file", "own")
	if err := errors.Join(os.Chmod(directory+"/secret", 0o600), os.Chown(directory+"/own", user.UID, user.GID), os.Chmod(directory+"/own", 0o700)); err != nil {
		t.Fatal(err)
	}
	addProfile(t, "real", `{"sandbox": {"gvisor": true, "user": "tester"}, "run": {"command": "echo ready; exec sleep 1206"}}`)
	f := startWaiting(t, "real")
	defer f.end()
	expectText(t, execIn(t, "real", "id; pwd; grep -E 'NoNewPrivs|Cap(Inh|Prm|Eff|Bnd|Amb)' /proc/self/status | tr -s '\\t' ' '; ps -o user= -C sleep"), identityOf(t, "tester")+"/home/tester\n"+
		"CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapBnd: 0000000000000000\nCapAmb: 0000000000000000\nNoNewPrivs: 1\ntester\n")
	expectText(t, execIn(t, "real", "grep -E 'Uid|CapEff' /proc/$PPID/status | tr -s '\\t' ' '"), // the wrapper of the program
		fmt.Sprintf("Uid: %d %[1]d %[1]d %[1]d\nCapEff: 0000000000000000\n", user.UID))
	expectText(t, inSandbox(t, `{"gvisor": true, "user": "syslog"}`, "id"), identityOf(t, "syslog")) // a member of further groups
	expectText(t, execIn(t, "real", "cd "+directory+"/own; cat file; echo new > new"), "own")
	if owner := ownerOfFile(t, directory+"/own/new"); owner != user.UID {
		t.Errorf("a new file belongs to the user %d", owner)
	}
	for _, command := range []string{
		"cat " + directory + "/secret", "cat /etc/shadow", "touch /etc/changed", "sudo --non-interactive true", "umount /proc", "mount -t tmpfs x /mnt", "hostname changed",
		"ls /proc/1/root/", "kill -TERM 1", "ls /etc/pallium/virtuser",
	} {
		if got := pallium(t, "exec", "real", "sh", "-c", command); got.status == 0 || got.stdout != "" || strings.HasPrefix(got.stderr, "Error: ") {
			t.Errorf("%s: got %+v", command, got)
		}
	}
	// The program can use the files that it inherits, but they still belong to root.
	script := `umask 077; cd "$1"; pallium --loglevel ERROR exec real cat < secret > result 2>&1; stat --format '%n %U %G %a' secret result; cat result`
	runCommand(t, exec.Command("bash", "-c", script, "bash", directory), "").expect(t, 0, "secret root root 600\nresult root root 600\nsecret", "")
	// If this user starts pallium, it cannot open the pipes of root again. Even so, the rest of the input remains for other programs.
	account := testerAccount(t)
	cmd := exec.Command("sh", "-c", `pallium --loglevel ERROR exec '{"sandbox": {"gvisor": true}}' sh -c 'read -r line; echo "got $line"'; cat`)
	cmd.Dir, cmd.SysProcAttr = "/", &syscall.SysProcAttr{Credential: lookupTester(t)}
	cmd.Env = append(os.Environ(), "HOME="+account.HomeDir, "XDG_RUNTIME_DIR=/run/user/"+account.Uid)
	runCommand(t, cmd, "1\n2\n3\n").expect(t, 0, "got 1\n2\n3\n", "")
	// The user is only a default. Root has all privileges, no matter whether the profile names it.
	pallium(t, "exec", "--root", "real", "sh", "-c", "id --user; cat "+directory+"/secret").expect(t, 0, "0\nsecret", "")
	capabilities := `grep CapEff /proc/self/status`
	root := inSandbox(t, `{"gvisor": true, "user": "root"}`, capabilities)
	expectText(t, root, inSandbox(t, `{"gvisor": true}`, capabilities))
	if strings.Contains(root, "0000000000000000") {
		t.Errorf("root has no capabilities: %s", root)
	}
	u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
	program := startProcess(t, palliumCommand("exec", "real", "sh", "-c", "stat --format %U $(tty); echo open > /dev/tty; read line; echo got-$line"), u.use)
	u.expect("tester\r\nopen")
	u.enter("input\r")
	u.expect("got-input")
	if status := program.wait(); status != 0 {
		t.Errorf("got the status %d", status)
	}
}

// TestGVisorFailure checks the messages if gVisor does not work, and that nothing remains.
func TestGVisorFailure(t *testing.T) {
	check := newSessionCheck(t)
	const profile = `{"sandbox": {"gvisor": true}}`
	// start returns a command that uses the test program instead of runsc.
	start := func(t *testing.T, instruction string) *exec.Cmd {
		t.Helper()
		directory := t.TempDir()
		writeFile(t, filepath.Join(directory, gvisor.CompanionDirectory, "instruction"), instruction)
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(executable, filepath.Join(directory, gvisor.Program)); err != nil {
			t.Fatal(err)
		}
		cmd := palliumCommand("exec", profile, "true")
		cmd.Env = append(os.Environ(), "PATH="+directory+":/usr/bin:/bin")
		return cmd
	}
	t.Run("missing", func(t *testing.T) {
		cmd := palliumCommand("exec", profile, "true")
		cmd.Env = append(os.Environ(), "PATH=/usr/bin:/bin")
		runCommand(t, cmd, "").expect(t, 1, "", "Error: the program \"runsc\" is needed, but it is not installed: executable file not found in $PATH\n")
	})
	t.Run("script", func(t *testing.T) {
		cmd := palliumCommand("exec", profile, "true")
		program := addProgram(t, "exit 0")
		if err := os.Rename(program, filepath.Join(filepath.Dir(program), gvisor.Program)); err != nil {
			t.Fatal(err)
		}
		cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(program)+":/usr/bin:/bin")
		runCommand(t, cmd, "").expect(t, 1, "", "Error: cannot start gVisor: cannot start runsc: it is not a statically linked program, and nothing else is available "+
			"to it: no such file or directory\n")
	})
	t.Run("failure", func(t *testing.T) {
		runCommand(t, start(t, "fail"), "").expect(t, 1, "", "Error: cannot start gVisor: runsc has ended: exit status 5\noutput\nthe reason [31m\n")
	})
	t.Run("interrupted start", func(t *testing.T) {
		started := t.TempDir() + "/started"
		f := startProcess(t, start(t, "wait "+started), nil)
		f.whileRunning(func() error {
			_, err := os.Stat(started)
			return err
		})
		f.signal(syscall.SIGINT)
		start := time.Now()
		if status := f.wait(); status != 130 || f.text() != "Interrupted.\n" {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
		if waited := time.Since(start); waited > 5*time.Second {
			t.Errorf("the start has ended only after %v", waited)
		}
	})
	t.Run("killed wrapper", func(t *testing.T) {
		// The program ends its own wrapper as well, so nobody knows its status.
		f := startPallium(t, "exec", profile, "sh", "-c", "echo ready; sleep 0.1; kill -KILL -1; exec sleep 1209")
		f.waitForText("ready")
		start := time.Now()
		if status := f.wait(); status != 137 || f.text() != "ready\n" {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
		if waited := time.Since(start); waited > 10*time.Second {
			t.Errorf("the session has ended only after %v", waited)
		}
	})
	t.Run("unexpected end", func(t *testing.T) {
		f := startPallium(t, "exec", `{"sandbox": {"gvisor": true}}`, "sh", "-c", "echo ready; exec sleep 1208")
		f.waitForText("ready")
		killGuest(t, f.cmd.Process.Pid)
		start := time.Now()
		if status := f.wait(); status != 1 || !strings.Contains(f.text(), "gVisor has ended unexpectedly") {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
		if waited := time.Since(start); waited > 10*time.Second {
			t.Errorf("the session has ended only after %v", waited)
		}
	})
	check.nothingRemains()
}

// killGuest ends gVisor by force. The given process has to be the one that has started the session, or an ancestor of it.
func killGuest(t *testing.T, ancestor int) {
	t.Helper()
	eventually(t, func() error {
		out, _ := exec.Command("pgrep", "--full", "^runsc-(sandbox|sentry) ").Output()
		for _, process := range strings.Fields(string(out)) {
			if pid, err := strconv.Atoi(process); err == nil && isDescendant(process, ancestor) { // not one of another session
				return unix.Kill(pid, unix.SIGKILL)
			}
		}
		return errors.New("the process that runs all programs does not exist")
	})
}

// onGVisor is what follows the properties of the network in a profile, so that programs run on gVisor.
const onGVisor = `, "sandbox": {"gvisor": true}`

// TestGVisorNetwork checks that programs on gVisor use the network of the session as all others do.
func TestGVisorNetwork(t *testing.T) {
	newPalliumClient(t, services.SOCKS).forEachUser(t, testGuestNetwork)
}

func testGuestNetwork(t *testing.T, c palliumClient) {
	t.Run("tunnel", func(t *testing.T) {
		c.expectRestored(t)
		proxy := c.lab.SOCKS
		capture := c.lab.Capture(t)
		before := len(c.lab.DNS.Queries())
		s := c.start(t, chainOf(socksHop(c.lab, proxy.IPv4).with("dns", []string{public4})).String()+onGVisor)
		for name, want := range map[string]netip.Addr{services.WebIPv4Name: proxy.IPv4, services.WebIPv6Name: proxy.IPv6, "[" + public6 + "]": proxy.IPv6} {
			c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "http://"+name).expect(t, 0, want.String(), "")
		}
		c.testDownload(t, s, 3<<20)
		if got := c.pallium(t, "exec", s.profile, "sh", "-c", "ip -4 route show default | grep -c default; dmesg | grep -c 'Starting gVisor'"); got != (outcome{0, "1\n1\n", ""}) {
			t.Errorf("got %+v", got)
		}
		s.end()
		capture.CheckLeaks(t, proxy.IPv4)
		queries := c.lab.DNS.Queries()[before:]
		for _, query := range queries {
			if !proxy.Contains(query.Client.Addr().String()) || query.Server.String() != public4 {
				t.Errorf("unexpected query: %v", query)
			}
		}
		if len(queries) == 0 {
			t.Error("the DNS server has not got any query")
		}
	})
	t.Run("port forwarding", func(t *testing.T) {
		s := c.start(t, `{"port_forwarding": {"local": ["tcp://127.0.0.1:1337:127.0.0.1:8000"]}}`+onGVisor)
		server := startProcess(t, c.command("exec", s.profile, "python3", "-c", "import socket; s = socket.create_server(('127.0.0.1', 8000)); print('ready', flush=True); "+
			"c, a = s.accept(); c.sendall(c.recv(5) + b' from the guest')"), nil)
		server.waitForText("ready")
		if got := c.shell(t, "exec bash -c 'exec 3<> /dev/tcp/127.0.0.1/1337; printf hello >&3; cat <&3'"); got != "hello from the guest" {
			t.Errorf("got the answer %q", got)
		}
		server.wait()
	})
	t.Run("late host services", func(t *testing.T) {
		// Name services of the host would use another network. A service can start during the session.
		remove := func() { c.shell(t, "rm -rf /run/nscd") }
		remove()
		defer remove()
		s := c.start(t, chainOf(object{"type": "dummy", "dns": []string{public4}}).String()+onGVisor)
		for range 2 {
			remove()
			c.shell(t, "mkdir /run/nscd; touch /run/nscd/socket")
			eventually(t, func() error {
				if got := s.exec(t, 1, "ls -A /run/nscd /run/systemd/resolve"); got != "/run/nscd:\n\n/run/systemd/resolve:" {
					return fmt.Errorf("the programs see the files %q", got)
				}
				return nil
			})
		}
		if text := s.text(); text != "ready\n" {
			t.Errorf("got the messages %q", text)
		}
	})
}

// TestGuestNamespace changes a set of namespaces after the start of gVisor.
func TestGuestNamespace(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	installation, err := gvisor.Find(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Umask(unix.Umask(0o027)) // Programs inherit it.
	directory := t.TempDir()
	writeFile(t, directory+"/covered/file", "covered")
	writeFile(t, directory+"/source", "source")
	resolvConf := func(content string) map[string]netns.File {
		return map[string]netns.File{dns.ResolvConfPath: {Content: []byte(content), Mode: 0o644}}
	}
	set := createSet(t, netns.Config{EtcDir: t.TempDir(), Files: resolvConf("first"), GVisor: &installation, Hostname: "guest"})
	if _, err := set.Start(t.Context(), netns.Program{Args: []string{"true"}}); err == nil || err.Error() != "gVisor is not ready yet" {
		t.Errorf("got the error %v from a program that is too early", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), waitTime)
	defer cancel()
	if err := set.StartGuest(ctx); err != nil {
		t.Fatal(err)
	}
	ctx = t.Context()
	script := "cd " + directory + "; cat /etc/resolv.conf; echo; for name in covered new; do echo $name: $(ls -A $name 2> /dev/null); done; cat new/target 2> /dev/null || echo missing"
	expectOutput(t, set.Start, script, "first\ncovered: file\nnew:\nmissing")
	if err := set.ReplaceFiles(ctx, resolvConf("second")); err != nil {
		t.Fatal(err)
	}
	if err := set.Mount(ctx, []netns.Mount{
		{Target: directory + "/covered", Type: "tmpfs"}, {Target: directory + "/new", Type: "tmpfs"}, {Source: directory + "/source", Target: directory + "/new/target"},
	}); err != nil {
		t.Fatal(err)
	}
	expectOutput(t, set.Start, script, "second\ncovered:\nnew: target\nsource")
	if content, err := set.ReadFile(ctx, dns.ResolvConfPath); err != nil || string(content) != "second" {
		t.Errorf("got the content %q (%v)", content, err)
	}
	expectOutput(t, set.Start, "umask; hostname; echo changed > /etc/resolv.conf; cat /etc/resolv.conf", "0027\nguest\nchanged")
	if content, err := os.ReadFile(dns.ResolvConfPath); err != nil || strings.Contains(string(content), "changed") {
		t.Errorf("the file of the host contains %q (%v)", content, err)
	}
	// Without gVisor, the set cannot run programs any more, so it ends as well.
	killGuest(t, os.Getpid())
	select {
	case <-set.Done():
	case <-time.After(waitTime):
		t.Fatal("the namespaces still exist")
	}
	const want = "the init process has ended unexpectedly: exit status 1"
	if err := set.Mount(t.Context(), []netns.Mount{{Target: "/mnt", Type: "tmpfs"}}); err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %s", err, want)
	}
}
