package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/terminal"
)

const joinRole = "test-join"

func init() {
	// This role starts the program true in the first set of the session with the given socket.
	reexec.Register(joinRole, func(args []string) int {
		ctx, cancel := context.WithTimeout(context.Background(), waitTime)
		defer cancel()
		process, err := netns.Join(ctx, args[0], 0, netns.Program{Args: []string{"true"}, Env: os.Environ()})
		if err != nil {
			fmt.Println("Error:", err)
			return 1
		}
		defer process.Close()
		status, err := process.Wait()
		fmt.Println("joined", status, err)
		return 0
	})
}

// requireTester makes sure that a test does not run with root privileges.
func requireTester(t *testing.T) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Fatal("this test must run without root privileges")
	}
}

// TestUnprivileged checks what users without root privileges can do.
func TestUnprivileged(t *testing.T) {
	requireTester(t)
	uid, gid := os.Getuid(), os.Getgid()
	addProfile(t, "unprivileged", `{"run": {"command": "echo ready; exec sleep 1122"}}`)
	startWaiting(t, "unprivileged")
	exec := func(t *testing.T, args ...string) outcome {
		t.Helper()
		return pallium(t, append([]string{"exec", "unprivileged"}, args...)...)
	}

	t.Run("run", func(t *testing.T) {
		as := func(script string) string {
			t.Helper()
			got := exec(t, "sh", "-ec", script)
			if got.status != 0 || got.stderr != "" {
				t.Fatalf("%s: got %+v", script, got)
			}
			return strings.TrimSpace(got.stdout)
		}
		if got, want := as("id -u; id -g; id -un"), fmt.Sprintf("%d\n%d\ntester", uid, gid); got != want {
			t.Errorf("got the identity %q, want %q", got, want)
		}
		if got, want := as("cat /proc/self/uid_map /proc/self/gid_map | tr -s ' '"), fmt.Sprintf("%d 0 1\n %d 0 1", uid, gid); got != want {
			t.Errorf("got the maps %q, want %q", got, want)
		}
		if got := as("grep -E 'Cap(Inh|Prm|Eff|Amb)' /proc/self/status | tr -d '\t\n'"); got != "CapInh:0000000000000000CapPrm:0000000000000000"+
			"CapEff:0000000000000000CapAmb:0000000000000000" {
			t.Errorf("the program has capabilities: %s", got)
		}

		// The program has the permissions of the user, and new files belong to them.
		path := filepath.Join(t.TempDir(), "file")
		if got := as(fmt.Sprintf("echo content > %s; stat --format %%u:%%g %[1]s; test -w \"$HOME\"; ! test -r /etc/shadow", path)); got !=
			fmt.Sprintf("%d:%d", uid, gid) {
			t.Errorf("the owner of a new file is %s in the namespaces", got)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if stat := info.Sys().(*syscall.Stat_t); int(stat.Uid) != uid || int(stat.Gid) != gid {
			t.Errorf("the owner of a new file is %d:%d", stat.Uid, stat.Gid)
		}

		// It has no power over the namespaces, not even with sudo, although the user may use that otherwise.
		for _, command := range []string{
			"mount -t tmpfs tmpfs /mnt", "umount /proc", "ip link set dev " + previousName + " down", "hostname changed",
			"sudo --non-interactive true", "nsenter --target 1 --net true",
		} {
			if got := exec(t, strings.Fields(command)...); got.status <= 0 || strings.HasPrefix(got.stderr, "Error: cannot start") {
				t.Errorf("%s: got %+v, want an error of the program", command, got)
			}
		}
		// It cannot control the init process like a debugger either, although both have the same user ID.
		for _, script := range []string{"ls /proc/1/root/", "cat /proc/1/environ", "ls /proc/1/fd/0/", ": < /proc/1/mem"} {
			if got := exec(t, "sh", "-c", script); got.status <= 0 || got.stdout != "" || !strings.Contains(got.stderr, "Permission denied") {
				t.Errorf("%s: got %+v, want an error", script, got)
			}
		}
		// The files in the overlay on /etc belong to the user. Changing them has no effect on the system.
		as("echo changed > /etc/resolv.conf.new; mv /etc/resolv.conf.new /etc/resolv.conf; grep changed /etc/resolv.conf")
		if content, err := os.ReadFile(dns.ResolvConfPath); err != nil || strings.Contains(string(content), "changed") {
			t.Errorf("%s of the system contains %q (%v)", dns.ResolvConfPath, content, err)
		}
		if got := as("cat /proc/sys/kernel/hostname; ip -oneline link show up | cut -d ' ' -f 2"); got != "pallium\nlo:\n"+previousName+":" {
			t.Errorf("got the host name and the network interfaces %q", got)
		}
		// Browsers use further user namespaces for their own sandbox.
		if got := as("unshare --user --map-root-user --net id -u"); got != "0" {
			t.Errorf("got the user %s in another user namespace", got)
		}
	})

	t.Run("ping", func(t *testing.T) {
		// The program needs a raw socket or the permission of the kernel. Only the latter is possible here.
		for _, address := range []string{"127.0.0.1", "::1", "$(ip -4 route show default | cut -d ' ' -f 3)"} {
			if got := exec(t, "sh", "-c", "ping -c 1 -W 20 "+address); got.status != 0 || got.stderr != "" {
				t.Errorf("%s: got %+v", address, got)
			}
		}
	})

	session := startSession(t, newSessionConfig(t))
	start := session.join(1)
	t.Run("root of the set", func(t *testing.T) {
		expectOutput(t, start, "id -u; id -g; ip link set dev "+linkName+" mtu 1400; mount -t tmpfs tmpfs /mnt; stat -f -c %T /mnt", "0\n0\ntmpfs")
		// Root is only root of the set.
		for _, command := range []string{"cat /etc/shadow", "touch /usr/file", "chown 1:1 /tmp", "mknod /tmp/device c 1 3"} {
			if out, status := run(t, start, netns.Program{Args: strings.Fields(command)}); status <= 0 {
				t.Errorf("%s: got the status %d, want an error: %s", command, status, out)
			}
		}
	})

	t.Run("hidden processes", func(t *testing.T) {
		// Root of the set can remove the mount that hides /proc of the system. The kernel must still not give away the PID
		// namespace of the system, with which a program could join any set.
		script := "umount /proc; echo /proc/[0-9]* | wc -w; for link in /proc/[0-9]*/ns/pid; do readlink $link || true; done 2> /dev/null | sort -u"
		own, err := namespaceOf(session.Inits[1], "pid")
		if err != nil {
			t.Fatal(err)
		}
		count, visible, _ := strings.Cut(shell(t, start, script), "\n")
		if number, err := strconv.Atoi(count); err != nil || number < 20 {
			t.Errorf("got %s processes (%v), want all of the system", count, err)
		}
		if visible != own {
			t.Errorf("root of the set has access to the PID namespaces %q, want only its own one %s", visible, own)
		}
	})

	t.Run("sets are separate", func(t *testing.T) {
		// Even with a file for the namespace of the other set, root of one set cannot enter it.
		for _, kind := range []string{"net", "mnt", "pid", "uts", "ipc", "user"} {
			for i, process := range []int{session.Inits[0], os.Getpid()} {
				namespace, err := os.Open(fmt.Sprintf("/proc/%d/ns/%s", process, kind))
				if err != nil {
					t.Fatal(err)
				}
				program := netns.Program{
					Args: []string{"nsenter", fmt.Sprintf("--%s=/proc/self/fd/3", strings.Replace(kind, "mnt", "mount", 1)), "true"}, ExtraFiles: []*os.File{namespace},
				}
				if out, status := run(t, start, program); status <= 0 || !strings.Contains(out, "Operation not permitted") {
					t.Errorf("got the status %d after entering the %s namespace of %s: %s", status, kind, []string{"the other set", "the system"}[i], out)
				}
				namespace.Close()
			}
		}
	})
}

// TestPrivileged checks the identity of programs in a session with root privileges.
func TestPrivileged(t *testing.T) {
	if os.Getuid() != 0 {
		t.Fatal("this test requires root privileges")
	}
	user := tester(t)
	start := startSession(t, newSessionConfig(t)).join(1)
	if got, want := shellAs(t, start, user, "id -u; id -g; id -G; grep CapEff /proc/self/status"), fmt.Sprintf("%d\n%d\n%[2]d\nCapEff:\t0000000000000000",
		user.UID, user.GID); got != want {
		t.Errorf("got the identity %q, want %q", got, want)
	}
	inGroups := &netns.User{UID: user.UID, GID: user.GID, Groups: []int{user.GID, 4, 1234}}
	if got, want := shellAs(t, start, inGroups, "id -G"), fmt.Sprintf("%d 4 1234", user.GID); got != want {
		t.Errorf("got the groups %q, want %q", got, want)
	}
	expectOutput(t, start, "id -u; id -G; ip link set dev "+linkName+" mtu 1400; mount -t tmpfs tmpfs /mnt; stat -f -c %T /mnt", "0\n0\ntmpfs")
	// Without further measures, the user could use sudo as on the system.
	if got := shellAs(t, start, user, "sudo --non-interactive id -u 2> /dev/null"); got != "0" {
		t.Errorf("got the user %s with sudo", got)
	}
}

// TestPrograms checks everything about programs that depends on the namespaces. The unit tests of internal/netns cover
// the rest.
func TestPrograms(t *testing.T) {
	config := newSessionConfig(t)
	// The program exists only in the namespaces.
	directory := t.TempDir()
	writeFile(t, directory+"/pallium-test-program", "#!/bin/sh\necho \"$0 $1 $VARIABLE\"; pwd; cat; exit 7\n")
	if err := os.Chmod(directory+"/pallium-test-program", 0o755); err != nil {
		t.Fatal(err)
	}
	config.Sets[1].Mounts = []netns.Mount{
		{Target: "/mnt", Type: "tmpfs"},
		{Source: directory, Target: "/mnt/programs"},
		{Target: "/mnt/directory", Type: "tmpfs"},
	}
	session := startSession(t, config)
	start := session.join(1)

	t.Run("search", func(t *testing.T) {
		stdin, err := os.Open(directory + "/pallium-test-program")
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		content, err := os.ReadFile(stdin.Name())
		if err != nil {
			t.Fatal(err)
		}
		out, status := run(t, start, netns.Program{
			Args: []string{"pallium-test-program", "a b"}, Env: []string{"PATH=/mnt/programs:/bin", "VARIABLE=\xff"}, Dir: "/mnt/directory", Stdin: stdin,
		})
		if want := "/mnt/programs/pallium-test-program a b \xff\n/mnt/directory\n" + strings.TrimSpace(string(content)); out != want || status != 7 {
			t.Errorf("got the status %d and the output %q, want %q", status, out, want)
		}
		if _, err := session.join(0)(t.Context(), netns.Program{Args: []string{"/mnt/programs/pallium-test-program"}}); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("got the error %v in the other set", err)
		}
	})

	t.Run("state of the sessions", func(t *testing.T) {
		expectOutput(t, start, "ls -A "+config.Directory, "")
	})

	t.Run("no new privileges", func(t *testing.T) {
		program := netns.Program{Args: []string{"sudo", "--non-interactive", "true"}, User: tester(t), NoNewPrivileges: true}
		if out, status := run(t, start, program); status <= 0 || !strings.Contains(out, "no new privileges") {
			t.Errorf("got the status %d from sudo: %s", status, out)
		}
		// Programs can use ping nevertheless. The kernel allows it without privileges.
		program.Args = []string{"ping", "-c", "1", "-W", "10", firstAddress}
		if out, status := run(t, start, program); status != 0 {
			t.Errorf("got the status %d from ping: %s", status, out)
		}
	})

	t.Run("orphans", func(t *testing.T) {
		// The init process collects processes whose parents have ended.
		shell(t, start, "(sleep 0.1 &) ; (sh -c 'sleep 0.1 & exit' &)")
		eventually(t, func() error {
			if out := shell(t, start, "ps -e -o stat=,comm= | grep '^Z' || true"); out != "" {
				return fmt.Errorf("these processes have not been collected: %s", out)
			}
			return nil
		})
	})

	t.Run("client ends", func(t *testing.T) {
		// The shell and the program in the background ignore the first signal.
		process, err := start(t.Context(), netns.Program{Args: []string{"sh", "-c", "trap '' TERM; sleep 1004 & wait"}, Env: os.Environ()})
		if err != nil {
			t.Fatal(err)
		}
		programs := func() string { return shell(t, start, "pgrep --list-full --full '[s]leep 1004$' || true") }
		eventually(t, func() error {
			if programs() == "" {
				return errors.New("the program has not started")
			}
			return nil
		})
		if err := process.Close(); err != nil {
			t.Error(err)
		}
		eventually(t, func() error {
			if out := programs(); out != "" {
				return fmt.Errorf("the program still runs: %s", out)
			}
			return nil
		})
	})
}

// TestJoin starts programs in a session that belongs to another front end.
func TestJoin(t *testing.T) {
	config := newSessionConfig(t)
	config.Exposed = true
	frontEnd := startFrontEnd(t, config.script("sleep 1001"), nil)
	session := frontEnd.waitForInfo()
	frontEnd.whileRunning(func() error {
		_, status := run(t, session.join(1), netns.Program{Args: []string{"pgrep", "--full", "^sleep 1001"}})
		if status != 0 {
			return errors.New("the program of the front end is not visible in its set")
		}
		return nil
	})

	t.Run("sets", func(t *testing.T) {
		if _, status := run(t, session.join(0), netns.Program{Args: []string{"pgrep", "--full", "^sleep 1001"}}); status != 1 {
			t.Error("the program of the front end is visible in the other set")
		}
		for index, want := range []string{firstAddress, secondAddress} {
			expectOutput(t, session.join(index), "ip -4 -oneline address show "+linkName+" | tr -s ' ' | cut -d ' ' -f 4 | cut -d / -f 1", want)
			namespace, err := namespaceOf(session.Inits[index], "net")
			if err != nil {
				t.Fatal(err)
			}
			expectOutput(t, session.join(index), "readlink /proc/self/ns/net", namespace)
		}
		expectOutput(t, session.join(0), "bash -c 'cat < /dev/tcp/"+secondAddress+"/7'", greeting)
		if _, err := session.join(2)(t.Context(), netns.Program{Args: []string{"true"}}); err == nil ||
			err.Error() != "cannot join the session: the session has no set 2" {
			t.Errorf("got the error %v for a set that does not exist", err)
		}
	})

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	joinCommand := []string{executable, "internal", joinRole}

	t.Run("other process", func(t *testing.T) {
		out, err := exec.CommandContext(t.Context(), joinCommand[0], append(joinCommand[1:], session.Socket)...).CombinedOutput()
		if err != nil || string(out) != "joined 0 <nil>\n" {
			t.Errorf("got %q (%v)", out, err)
		}
	})

	t.Run("from a set", func(t *testing.T) {
		// The socket is visible only because of the special configuration of this test.
		expectOutput(t, session.join(0), "ls "+session.Socket, session.Socket)
		for _, user := range []*netns.User{nil, tester(t)} {
			out, status := run(t, session.join(0), netns.Program{Args: append(joinCommand, session.Socket), User: user})
			want := "the session belongs to another PID namespace"
			if privileged() && user != nil {
				want = "permission denied"
			}
			if status != 1 || !strings.Contains(out, "cannot join the session: ") || !strings.Contains(out, want) {
				t.Errorf("got the status %d and %q as the user %v, want %q", status, out, user, want)
			}
		}
	})

	t.Run("another user", func(t *testing.T) {
		args, want := append([]string{"sudo", "--non-interactive"}, joinCommand...), "the session belongs to another user"
		var attributes *syscall.SysProcAttr
		if os.Getuid() == 0 {
			args, want = joinCommand, "permission denied"
			attributes = &syscall.SysProcAttr{Credential: lookupTester(t)}
		}
		cmd := exec.CommandContext(t.Context(), args[0], append(args[1:], session.Socket)...)
		cmd.SysProcAttr = attributes
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), want) {
			t.Errorf("got %q (%v), want %q", out, err, want)
		}
	})

	t.Run("ended", func(t *testing.T) {
		frontEnd.signal(syscall.SIGTERM)
		if status := frontEnd.wait(); status != 128+int(syscall.SIGTERM) {
			t.Errorf("got the status %d from the front end", status)
		}
		_, err := session.join(0)(t.Context(), netns.Program{Args: []string{"true"}})
		if want := "cannot join the session: the session is not running"; err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %s", err, want)
		}
	})
}

// TestExecutable checks that programs in the namespaces cannot change pallium through its init process.
func TestExecutable(t *testing.T) {
	requireTester(t)
	// This file belongs to the user, as after an installation without root privileges.
	path := filepath.Join(t.TempDir(), "program")
	executable, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, executable, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "readlink /proc/1/exe; printf x >> /proc/1/exe && echo changed; printf x 1<> /proc/1/exe && echo changed; true"
	frontEnd := startFrontEnd(t, newSessionConfig(t).script(script), func(cmd *exec.Cmd) { cmd.Path = path })
	if status := frontEnd.wait(); status != 0 {
		t.Errorf("got the status %d", status)
	}
	if out := frontEnd.text(); !strings.HasPrefix(out, "/memfd:pallium (deleted)\n") || strings.Contains(out, "changed") {
		t.Errorf("got the output %q", out)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, executable) {
		t.Errorf("the program has been changed (%v)", err)
	}
}

// TestRestrictions checks that pallium explains why it does not work on systems that restrict user namespaces.
func TestRestrictions(t *testing.T) {
	requireTester(t)
	const increase = "set them to a higher number"
	for _, test := range []struct{ name, value, want, solution string }{
		{"user/max_user_namespaces", "0", "cannot start the supervisor of the session: ", increase},
		{"user/max_user_namespaces", "2", "cannot create the namespaces: ", increase}, // one for the supervisor and one for the first set
		{"user/max_net_namespaces", "1", "user.max_net_namespaces", increase},
		{"kernel/apparmor_restrict_unprivileged_userns", "1", "kernel.apparmor_restrict_unprivileged_userns=1", "install the AppArmor profile"},
	} {
		t.Run(test.name+"="+test.value, func(t *testing.T) {
			setting := strings.ReplaceAll(test.name, "/", ".")
			original, err := sysutil.ReadSysctl(test.name)
			if err != nil {
				t.Fatal(err)
			}
			check := newLeakCheck(t)
			privilegedCommand(t, "sysctl", "--write", setting+"="+test.value)
			defer privilegedCommand(t, "sysctl", "--write", setting+"="+original)
			frontEnd := startFrontEnd(t, newSessionConfig(t).script("true"), nil)
			status, out := frontEnd.wait(), frontEnd.text()
			t.Log(out)
			if status != 1 || !strings.Contains(out, test.want) || !strings.Contains(out, "As root, "+test.solution) {
				t.Errorf("got the status %d, want 1 and a message that contains %q and the advice to %s", status, test.want, test.solution)
			}
			check.nothingRemains()
		})
	}
}

// terminalUser is the person in front of the terminal in which a front end runs.
type terminalUser struct {
	t          *testing.T
	controller *os.File
	terminal   *os.File
	seen       bytes.Buffer
	next       []byte // the end of what has been seen, which has not been expected yet
}

func newTerminalUser(t *testing.T, size terminal.Size) *terminalUser {
	t.Helper()
	controller, file, err := terminal.Open(size)
	if err != nil {
		t.Fatal(err)
	}
	u := &terminalUser{t: t, controller: controller, terminal: file}
	t.Cleanup(func() {
		controller.Close()
		file.Close()
		if t.Failed() {
			t.Logf("The terminal has shown:\n%q", &u.seen)
		}
	})
	return u
}

// use makes a command run in the terminal, as if a shell had started it there.
func (u *terminalUser) use(cmd *exec.Cmd) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = u.terminal, u.terminal, u.terminal
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
}

func (u *terminalUser) enter(text string) {
	u.t.Helper()
	if _, err := u.controller.WriteString(text); err != nil {
		u.t.Fatal(err)
	}
}

// expect waits until the terminal shows a text after the previous one. What has been typed appears there, too, so the text
// must be different.
func (u *terminalUser) expect(text string) {
	u.t.Helper()
	u.controller.SetReadDeadline(time.Now().Add(waitTime))
	buffer := make([]byte, 4096)
	for {
		if _, after, found := bytes.Cut(u.next, []byte(text)); found {
			u.next = after
			return
		}
		n, err := u.controller.Read(buffer)
		u.next = append(u.next, buffer[:n]...)
		u.seen.Write(buffer[:n])
		if err != nil {
			u.t.Fatalf("the terminal does not show %q (%v): %q", text, err, u.next)
		}
	}
}

func (u *terminalUser) mode() unix.Termios {
	u.t.Helper()
	mode, err := unix.IoctlGetTermios(int(u.terminal.Fd()), unix.TCGETS)
	if err != nil {
		u.t.Fatal(err)
	}
	return *mode
}

// TestTerminal uses an interactive shell in a session, as root and as the user.
func TestTerminal(t *testing.T) {
	for name, user := range map[string]*netns.User{"root": nil, "tester": tester(t)} {
		t.Run(name, func(t *testing.T) {
			u := newTerminalUser(t, terminal.Size{Rows: 33, Columns: 101})
			mode := u.mode()
			config := newSessionConfig(t).script("")
			config.Program.Args = []string{"bash", "--norc", "--noprofile", "-i"}
			config.Program.User = user
			frontEnd := startFrontEnd(t, config, u.use)

			u.enter("PS1=\r")
			u.enter("echo \"size $(stty size)\"\r")
			u.expect("size 33 101")
			// The terminal has a name in the namespaces, and belongs to the user.
			u.enter("test -c \"$(tty)\" && test \"$(stat -c %u \"$(tty)\")\" = \"$(id -u)\" && echo test > \"$(tty)\" && : < /dev/tty && echo name-$((1 + 1))\r")
			u.expect("name-2")
			// It is not that of the user of the front end, which root in the namespaces cannot reach through other processes
			// either.
			u.enter("echo \"$(tty) of the set\"\r")
			u.expect("/dev/pts/")
			u.enter("echo \"terminals of others: $(ls -l /proc/1/fd 2>/dev/null | grep -c /dev/pts)\"\r")
			u.expect("terminals of others: 0")

			if err := terminal.SetSize(u.controller, terminal.Size{Rows: 50, Columns: 120}); err != nil {
				t.Fatal(err)
			}
			u.enter("until [ \"$(stty size)\" = '50 120' ]; do sleep 0.1; done; echo size-$((1 + 1))\r")
			u.expect("size-2")

			// Special keys affect only the program in the foreground of the shell. The program writes the text itself, because
			// bash can lose Ctrl+C while it is starting one.
			u.enter("sh -c 'echo waiting-$((1 + 1)); exec sleep 1002'\r")
			u.expect("waiting-2")
			u.enter("\x03")
			u.enter("echo status-$?\r")
			u.expect("status-130")
			u.enter("sh -c 'echo waiting-$((1 + 2)); exec sleep 1003'\r")
			u.expect("waiting-3")
			u.enter("\x1a")
			u.expect("Stopped")
			u.enter("kill %1; echo killed-$((1 + 1)); exit 9\r")
			u.expect("killed-2")
			u.enter("exit 9\r") // The shell warns if there are stopped jobs.
			if status := frontEnd.wait(); status != 9 {
				t.Errorf("got the status %d, want 9", status)
			}
			if after := u.mode(); after != mode {
				t.Errorf("the mode of the terminal has changed from %+v to %+v", mode, after)
			}
		})
	}

	t.Run("hangup", func(t *testing.T) {
		config := newSessionConfig(t).script("trap '' HUP; echo ready; while true; do sleep 1; done")
		check := newLeakCheck(t, config.Session.Directory)
		u := newTerminalUser(t, terminal.Size{Rows: 24, Columns: 80})
		frontEnd := startFrontEnd(t, config, u.use)
		u.expect("ready")
		u.terminal.Close()
		u.controller.Close() // The user closes the window.
		frontEnd.wait()
		check.nothingRemains()
	})

	t.Run("SIGTERM", func(t *testing.T) {
		u := newTerminalUser(t, terminal.Size{Rows: 24, Columns: 80})
		mode := u.mode()
		frontEnd := startFrontEnd(t, newSessionConfig(t).script("stty raw < /dev/tty && echo ready && exec sleep 1005"), u.use)
		u.expect("ready")
		if u.mode() == mode {
			t.Error("the terminal of the user is not in raw mode")
		}
		frontEnd.signal(syscall.SIGTERM)
		if status := frontEnd.wait(); status != 128+int(syscall.SIGTERM) {
			t.Errorf("got the status %d", status)
		}
		if after := u.mode(); after != mode {
			t.Errorf("the mode of the terminal has changed from %+v to %+v", mode, after)
		}
	})
}

// TestSignals checks that signals for the front end reach the program.
func TestSignals(t *testing.T) {
	for name, user := range map[string]*netns.User{"root": nil, "tester": tester(t)} {
		t.Run(name, func(t *testing.T) {
			config := newSessionConfig(t).script(`
				for signal in INT QUIT TERM HUP USR1 USR2; do trap "echo got-$signal" $signal; done
				echo ready
				while true; do sleep 0.1; done`)
			config.Program.User = user
			frontEnd := startFrontEnd(t, config, nil)
			frontEnd.waitForText("ready")
			for _, signal := range []syscall.Signal{syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGHUP, syscall.SIGTERM} {
				frontEnd.signal(signal)
				frontEnd.waitForText("got-" + strings.TrimPrefix(unix.SignalName(signal), "SIG"))
			}
			// The program does not end after SIGHUP and SIGTERM, so it is killed.
			if status := frontEnd.wait(); status != 128+int(syscall.SIGKILL) {
				t.Errorf("got the status %d", status)
			}
		})
	}
}
