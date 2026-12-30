package integration

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/terminal"
)

// The following tests check which files programs can access in a sandbox, and which identity and permissions they have.

// inSandbox runs a shell script in a new session, whose sandbox has the given properties, and returns its output.
func inSandbox(t *testing.T, sandbox, script string) string {
	t.Helper()
	got := pallium(t, "exec", fmt.Sprintf(`{"sandbox": %s}`, sandbox), "sh", "-ec", script)
	if got.status != 0 || got.stderr != "" {
		t.Fatalf("the script %q has failed in the sandbox %s: %+v", script, sandbox, got)
	}
	return got.stdout
}

// execIn runs a shell script in the running session of a profile and returns its output.
func execIn(t *testing.T, profile, script string) string {
	t.Helper()
	got := pallium(t, "exec", profile, "sh", "-ec", script)
	if got.status != 0 || got.stderr != "" {
		t.Fatalf("the script %q has failed in a session of %s: %+v", script, profile, got)
	}
	return got.stdout
}

func expectText(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("got the output\n%s\nwant\n%s", got, want)
	}
}

// virtualUser makes sure that a virtual user does not exist before and after the test. It returns the directory with the files of
// the user on the host.
func virtualUser(t *testing.T, name string) string {
	t.Helper()
	directory := filepath.Join(palliumDirs(t).VirtualUsers(), name)
	remove := func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	}
	remove()
	t.Cleanup(remove)
	return directory
}

// serve makes a server available at the path of a socket.
func serve(t *testing.T, path, answer string) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, answer) }))
}

// TestDefaultIsolation checks that programs have access to everything apart from the network if the profile has no sandbox.
func TestDefaultIsolation(t *testing.T) {
	t.Chdir(t.TempDir())
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("HOME") == "" { // This is usual for services of the system.
		t.Setenv("HOME", "/root")
	}
	writeFile(t, "file", "of the host")
	if err := os.MkdirAll("/tmp/.X11-unix", 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	display := fmt.Sprintf("/tmp/.X11-unix/X%d", 1000+os.Getuid())
	os.Remove(display)
	serve(t, display, "windows")

	cmd := palliumCommand("exec", "{}", "sh", "-ec", `cat file; echo; echo changed > file; curl -sS --unix-socket $SOCKET http://display; echo
		pwd; echo "$HOME,$VARIABLE"; id -u; id -G; ls -A "$HOME" | wc -l; grep NoNewPrivs /proc/self/status | tr -s '\t' ' '
		for kind in cgroup ipc mnt net pid uts; do readlink /proc/self/ns/$kind; done`)
	cmd.Env = append(os.Environ(), "VARIABLE=a b", "SOCKET="+display)
	got := runCommand(t, cmd, "")
	if got.status != 0 || got.stderr != "" {
		t.Fatalf("got %+v", got)
	}
	entries, err := os.ReadDir(os.Getenv("HOME"))
	if err != nil {
		t.Fatal(err)
	}
	groups, err := exec.Command("id", "-G").Output()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 { // A user namespace contains only one group.
		groups = []byte(strings.Fields(string(groups))[0])
	}
	want := fmt.Sprintf("of the host\nwindows\n%s\n%s,a b\n%d\n%s\n%d\nNoNewPrivs: 0\n", directory, os.Getenv("HOME"), os.Getuid(),
		strings.TrimSpace(string(groups)), len(entries))
	identity, namespaces := got.stdout[:min(len(want), len(got.stdout))], got.stdout[min(len(want), len(got.stdout)):]
	if os.Getuid() != 0 {
		identity = strings.Replace(identity, " 65534\n", "\n", 1)
	}
	expectText(t, identity, want)
	checkFile(t, "file", "changed\n")
	for i, kind := range []string{"cgroup", "ipc", "mnt", "net", "pid", "uts"} {
		own, err := namespaceOf("self", kind)
		if err != nil {
			t.Fatal(err)
		}
		if lines := strings.Fields(namespaces); len(lines) != 6 || (lines[i] == own) != (kind == "cgroup") {
			t.Errorf("got the namespaces %q, and the host has %s", lines, own)
		}
	}
}

// TestVirtualUser runs programs as a user that exists only in the sandbox.
func TestVirtualUser(t *testing.T) {
	check := newSessionCheck(t)
	home := virtualUser(t, "johndoe") + "/home"
	directory := t.TempDir()
	t.Chdir(directory)
	writeFile(t, "skeleton/.config/program", "settings")
	writeFile(t, "downloads/file1", "download")
	if err := os.Symlink("../downloads/file1", "skeleton/link"); err != nil {
		t.Fatal(err)
	}
	profile := fmt.Sprintf(`{
		"sandbox": {
			"virtuser": {"name": "johndoe", "skeleton": "%s/skeleton"}, "paths": {"bind": [["/mnt", "%[1]s/downloads"], ["/home/johndoe/shared", "downloads"]]}
		},
		"run": {"command": "pwd; echo ready; exec sleep 1200"}
	}`, directory)
	addProfile(t, "john", profile)
	f := startWaiting(t, "john")
	expectText(t, f.text(), "/home/johndoe\nready\n")

	t.Run("identity", func(t *testing.T) {
		cmd := palliumCommand("exec", "john", "sh", "-ec", `whoami; id --user; id --group; echo "$HOME,$USER,$LOGNAME,$XDG_CONFIG_HOME,$VARIABLE"
			hostname; cat /etc/passwd /etc/group /etc/hostname; getent passwd | wc -l; echo ~johndoe`)
		cmd.Env = append(os.Environ(), "VARIABLE=a b", "XDG_CONFIG_HOME="+directory, "SHELL=/bin/unknown")
		shell := "/bin/bash" // that of both users in /etc/passwd of the host
		want := fmt.Sprintf("johndoe\n%d\n%d\n/home/johndoe,johndoe,johndoe,,a b\npallium\njohndoe:x:%[1]d:%d::/home/johndoe:%s\njohndoe:x:%[2]d:\npallium\n"+
			"1\n/home/johndoe\n", os.Getuid(), os.Getgid(), shell)
		runCommand(t, cmd, "").expect(t, 0, want, "")
	})

	t.Run("working_directory", func(t *testing.T) {
		expectText(t, execIn(t, "john", "pwd; ls /mnt; echo new > file"), "/home/johndoe\nfile1\n")
		expectFile(t, home+"/file", "new\n", 0o644)
		cmd := palliumCommand("shell", "john")
		cmd.Env = append(os.Environ(), "SHELL=/bin/sh")
		runCommand(t, cmd, "pwd").expect(t, 0, "/home/johndoe\n", "")
	})

	t.Run("isolation", func(t *testing.T) {
		var created []string
		for _, parent := range []string{"/tmp", "/var/tmp", "/dev/shm", os.Getenv("HOME")} {
			path := fmt.Sprintf("%s/pallium-test-%d", parent, os.Getuid())
			writeFile(t, path, "secret")
			t.Cleanup(func() { os.Remove(path) })
			created = append(created, path)
		}
		// Nothing of this is visible: the files, the home directories, sockets of services, and the processes of the host.
		script := fmt.Sprintf(`for path in %s %s /root /home/tester /opt /srv /boot /var/lib /var/log /var/cache /run/user /run/systemd /run/dbus /dev/sda /dev/kvm; do
				if [ -e $path ]; then echo $path; fi
			done
			ls -A /tmp /run /var/tmp /dev/shm /home /var; set -- /proc/[0-9]*; echo $#; cat /proc/1/cmdline | tr '\0' ' '`, strings.Join(created, " "), palliumDirs(t).VirtualUsers())
		// The processes are the init process, the command of the profile, and the shell.
		expectText(t, execIn(t, "john", script), "/dev/shm:\n\n/home:\njohndoe\n\n/run:\n\n/tmp:\n\n/var:\ntmp\n\n/var/tmp:\n3\npallium internal init ")
		// Every program can use the new directories. What it stores there is invisible for the host.
		execIn(t, "john", `for directory in /tmp /run /var/tmp /dev/shm; do
				[ $(stat --file-system --format %T $directory) = tmpfs ]; echo x > $directory/pallium-test-new && cat $directory/pallium-test-new
			done; mktemp; test -r /dev/urandom; echo x > /dev/null; ls /dev/pts/ptmx /dev/mqueue /dev/fd/ /sys/class`)
		for _, path := range created {
			checkFile(t, path, "secret")
			expectMissing(t, filepath.Dir(path)+"/pallium-test-new")
		}
		expectText(t, execIn(t, "john", "cat /tmp/pallium-test-new; ls -A /dev | tr '\\n' ' '"),
			"x\nfd full mqueue null ptmx pts random shm stderr stdin stdout tty urandom zero ")
	})

	t.Run("administrative_namespace", func(t *testing.T) { testAdministrativeNamespace(t) })

	restart := func() { f = startWaiting(t, "john") } // This session does not end together with a part of the test.
	t.Run("persistent_home", func(t *testing.T) {
		execIn(t, "john", "echo stays > persistent; mkdir -p Downloads; rm .config/program; echo from-sandbox > /mnt/file2; cat shared/file1")
		checkFile(t, "downloads/file2", "from-sandbox\n")
		// Another session uses the same home directory, both at the same time and later.
		second := startWaiting(t, "--new-session", "john")
		pallium(t, "exec", "-s1", "john", "cat", "persistent").expect(t, 0, "stays\n", "")
		second.end()
		f.end()
		expectFile(t, home+"/persistent", "stays\n", 0o644)
		if info, err := os.Stat(home); err != nil || info.Mode() != fs.ModeDir|0o700 {
			t.Errorf("got the home directory %v (%v)", info, err)
		}
		restart()
		expectText(t, execIn(t, "john", "cat persistent; ls -A . .config; cat link; readlink link || true"),
			"stays\n.:\n.config\nDownloads\nfile\nlink\npersistent\nshared\n\n.config:\ndownload")
	})

	t.Run("transfer", func(t *testing.T) { // the test test_mv of the Python version
		writeFile(t, "hello.txt", "Hello World")
		succeeds(t, "mv", "hello.txt", "--to", "john", "/home/johndoe/hello.txt")
		expectMissing(t, "hello.txt")
		expectText(t, execIn(t, "john", "cat hello.txt; stat --format ' %U' hello.txt"), "Hello World johndoe\n")
		succeeds(t, "mv", "--from", "john", "/home/johndoe/hello.txt", "hello.txt")
		expectFile(t, "hello.txt", "Hello World", 0o644)
		expectText(t, execIn(t, "john", "ls hello.txt 2> /dev/null || echo missing"), "missing\n")
		writeFile(t, "tree/sub/file", "deep")
		succeeds(t, "cp", "-r", "tree", "--to", "john", "/home/johndoe/testdir")
		expectText(t, execIn(t, "john", "cat testdir/sub/file"), "deep")
		checkFile(t, "tree/sub/file", "deep")
		// The paths are those in the sandbox, not those of the host.
		succeeds(t, "cp", "tree/sub/file", "--to", "john", "/tmp/file")
		expectText(t, execIn(t, "john", "cat /tmp/file"), "deep")
	})

	t.Run("terminal", func(t *testing.T) {
		u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
		f := startProcess(t, palliumCommand("exec", "john", "sh", "-c", "stty size; tty; [ $(stat --format %U $(tty)) = johndoe ]; echo status-$? > $(tty); read line; echo got-$line"), u.use)
		u.expect("31 99\r\n/dev/pts/0\r\nstatus-0")
		u.enter("input\r")
		u.expect("got-input")
		if status := f.wait(); status != 0 {
			t.Errorf("got the status %d", status)
		}
	})
	t.Run("root", func(t *testing.T) { testRootEnvironment(t, home) })
	f.end()
	check.nothingRemains()

	t.Run("hostname", func(t *testing.T) {
		expectText(t, inSandbox(t, `{"virtuser": "johndoe", "hostname": "computer"}`, "hostname; uname -n; cat /etc/hostname; getent hosts computer > /dev/null || true"),
			"computer\ncomputer\ncomputer\n")
	})
	t.Run("skeleton", func(t *testing.T) {
		home := virtualUser(t, "skeleton") + "/home"
		// By default, the directory is /etc/skel.
		expectText(t, inSandbox(t, `{"virtuser": "skeleton"}`, "cmp .bashrc /etc/skel/.bashrc; ls -A; rm .bashrc"), ".bash_logout\n.bashrc\n.profile\n")
		expectText(t, inSandbox(t, `{"virtuser": "skeleton"}`, "ls -A"), ".bash_logout\n.profile\n")
		if owner := ownerOfFile(t, home+"/.profile"); owner != os.Getuid() {
			t.Errorf("a file from the skeleton belongs to the user %d", owner)
		}
		virtualUser(t, "missing")
		pallium(t, "exec", `{"sandbox": {"virtuser": {"name": "missing", "skeleton": "/nonexistent"}}}`, "true").expect(t, 1, "",
			`Error: cannot prepare the home directory of the virtual user "missing": cannot copy the skeleton. The property "skeleton" of the virtual user `+
				"selects another directory, and false creates an empty home directory: open /nonexistent: no such file or directory\n")
	})
	t.Run("no_skeleton", func(t *testing.T) {
		virtualUser(t, "empty")
		expectText(t, inSandbox(t, `{"virtuser": {"name": "empty", "skeleton": false}}`, "ls -A; whoami; echo $HOME"), "empty\n/home/empty\n")
	})
	t.Run("temporary", func(t *testing.T) {
		script := `whoami; pwd; echo $HOME; stat --file-system --format %T .; stat --format '%a %U' .; ls -A; cmp .bashrc /etc/skel/.bashrc; echo x > new; cat new`
		const want = "tmp\n/home/tmp\n/home/tmp\ntmpfs\n700 tmp\n.bash_logout\n.bashrc\n.profile\nx\n"
		for range 2 { // The second time, everything is new again.
			expectText(t, inSandbox(t, `{"virtuser": "$tmp"}`, script), want)
		}
		expectText(t, inSandbox(t, `{"virtuser": {"name": "$tmp", "skeleton": "skeleton"}}`, "cat .config/program; ls -A"), "settings.config\nlink\n")
		expectText(t, inSandbox(t, `{"virtuser": {"name": "$tmp", "skeleton": false}}`, "ls -A"), "")
		// The places of these mounts exist before the content of the skeleton.
		expectText(t, inSandbox(t, `{"virtuser": {"name": "$tmp", "skeleton": "skeleton"}, "paths": {"bind": [
				["/home/tmp/.config/downloads", "downloads"], ["/home/tmp/.config/new/file", "downloads/file1"], ["/home/tmp/link", "downloads/file2"]
			]}}`, "cd .config; cat program downloads/file1 new/file ../link; touch new/file2; ls -A . .."),
			"settingsdownloaddownloadfrom-sandbox\n.:\ndownloads\nnew\nprogram\n\n..:\n.config\nlink\n")
		for _, name := range []string{"$tmp", "tmp"} {
			expectMissing(t, filepath.Join(palliumDirs(t).VirtualUsers(), name))
		}
	})
}

// testRootEnvironment checks that a program of root does not read any files of the virtual user johndoe, who could take control of
// it then.
func testRootEnvironment(t *testing.T, home string) {
	cmd := palliumCommand("exec", "--root", "john", "sh", "-ec", "env | sort; id --user; pwd")
	cmd.Env = []string{
		"PATH=/home/johndoe/bin:" + os.Getenv("PATH"), "HOME=/home/johndoe", "XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR"), "SHELL=/home/johndoe/bin/sh",
		"BASH_ENV=/home/johndoe/.bashrc", "TERM=xterm", "LANG=C.UTF-8", "LC_ALL=/home/johndoe/locale",
	}
	if configured := os.Getenv("HOME"); configured != "" {
		cmd.Env[1] = "HOME=" + configured // It determines the place of the profiles.
	}
	runCommand(t, cmd, "").expect(t, 0, "HOME=/\nLANG=C.UTF-8\nLOGNAME=root\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nPWD=/\n"+
		"SHELL=/bin/sh\nTERM=xterm\nUSER=root\n0\n/\n", "")

	execIn(t, "john", "echo 'echo executed > /tmp/planted' > .bashrc")
	defer os.Remove(home + "/.bashrc")
	for _, test := range []struct {
		options       []string
		want, planted string
	}{
		{nil, fmt.Sprintf("/bin/bash-%d", os.Getuid()), "executed\n"}, // This shows that the shell of the virtual user reads the file.
		{[]string{"--root"}, "/bin/bash-0", "missing\n"},
	} {
		u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
		cmd := palliumCommand(append(append([]string{"shell"}, test.options...), "john")...)
		cmd.Env = append(os.Environ(), "SHELL=/bin/bash")
		f := startProcess(t, cmd, u.use)
		u.expect("pallium:") // the prompt
		u.enter("echo $BASH-$(id --user); exit\r")
		u.expect(test.want)
		if status := f.wait(); status != 0 {
			t.Errorf("%q: got the status %d", test.options, status)
		}
		expectText(t, execIn(t, "john", "cat /tmp/planted 2> /dev/null || echo missing; rm -f /tmp/planted"), test.planted)
	}
}

// identityOf returns what the program id prints about a user of the host.
func identityOf(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command("id", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// ownerOfFile returns the ID of the user to whom a file belongs.
func ownerOfFile(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Uid)
}

// testAdministrativeNamespace checks that programs of the virtual user johndoe cannot change the sandbox, or leave it.
func testAdministrativeNamespace(t *testing.T) {
	status := execIn(t, "john", "grep -E 'NoNewPrivs|Cap(Inh|Prm|Eff|Amb)' /proc/self/status | tr -s '\t' ' '; ls /proc/self/fd | wc -l; readlink /proc/self/fd/* | grep -v '^pipe:' || true")
	if os.Getuid() == 0 {
		if !strings.Contains(status, "NoNewPrivs: 1\n") {
			t.Errorf("got the status %s", status)
		}
		return // Root has all privileges, about which a warning informs the user.
	}
	// The files are standard input, output and error, and the directory.
	expectText(t, status, "CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapAmb: 0000000000000000\nNoNewPrivs: 1\n4\n")

	// Each command prints something if it is successful.
	var script strings.Builder
	for _, command := range []string{
		// changes of the namespaces
		"umount /tmp", "umount --lazy /home/johndoe", "umount /etc/passwd", "umount /proc", "mount -t tmpfs x /mnt", "mount -o remount,rw /usr", "hostname changed",
		"ip link set lo down", "ip address add 192.0.2.1/32 dev lo", "ip route add 192.0.2.0/24 dev lo", "nft add table changed", "echo 1 > /proc/sys/net/ipv4/ip_forward",
		"chroot / true", "mknod /tmp/device b 8 0", "chown 1 /tmp",
		// files that programs of root use, such as those of "pallium exec --root"
		"touch /.bashrc", "mkdir /new", "mv /lib64 /new", "ln --symbolic --force --no-dereference /tmp /lib64", "touch /etc/ld.so.preload", "touch /home/new", "mv /home/johndoe /home/new",
		// ways to the init process and out of the sandbox
		"nsenter --target 1 --mount true", "nsenter --target 1 --user true", "nsenter --target 1 --net true", "ls /proc/1/root/", "ls /proc/1/cwd/", "ls /proc/1/fd/0",
		"cat /proc/1/environ", "cat /proc/1/mem", "cat /proc/1/maps", "cp /bin/true /proc/1/exe", "echo 0 > /proc/1/uid_map", "echo x > /proc/1/comm",
		// more privileges
		"sudo --non-interactive true", "su -c true", "cat /etc/shadow", "unshare --mount true", "unshare --net true",
		// the same as root in another user namespace
		"unshare --user --map-root-user --mount umount /tmp", "unshare --user --map-root-user --mount umount /etc/passwd",
		"unshare --user --map-root-user --mount umount /", "unshare --user --map-root-user nsenter --target 1 --mount true",
		"unshare --user --map-root-user cat /proc/1/root/etc/shadow", "unshare --user --map-root-user hostname changed", "unshare --user --map-root-user ip link set lo down",
	} {
		fmt.Fprintf(&script, "if (%s) > /dev/null 2>&1; then echo %q; fi\n", command, command)
	}
	expectText(t, execIn(t, "john", script.String()+"kill -KILL 1; hostname; unshare --user --map-root-user id -u"), "pallium\n0\n")
	// All this has had no effect on the sandbox.
	expectText(t, execIn(t, "john", "whoami; ip -o link show lo | grep -o ,UP,; ls /home"), "johndoe\n,UP,\njohndoe\n")
}

// TestPaths checks the rules for the file system.
func TestPaths(t *testing.T) {
	directory := t.TempDir()
	t.Chdir(directory)
	writeFile(t, "tree/visible", "visible")
	writeFile(t, "tree/secret/file", "secret")
	writeFile(t, "tree/key", "secret")
	writeFile(t, "single", "single")
	host := fmt.Sprintf("/dev/shm/pallium-test-paths-%d", os.Getuid())
	writeFile(t, host, "host")
	t.Cleanup(func() { os.Remove(host) })
	sandbox := func(format string, args ...any) string { return `{"paths": ` + fmt.Sprintf(format, args...) + `}` }

	t.Run("without_virtuser", func(t *testing.T) {
		// The identity is that of the host, but only a few files are accessible.
		script := fmt.Sprintf(`id --user; id --user --name; echo $HOME; ls -A /tmp /home /root %s 2>&1 || true; test -e %s || echo missing; ls -d /usr/bin /etc/passwd`,
			directory, host)
		name, err := exec.Command("id", "--user", "--name").Output()
		if err != nil {
			t.Fatal(err)
		}
		expectText(t, inSandbox(t, sandbox("{}"), script), fmt.Sprintf("%d\n%s%s\nls: cannot access '/home': No such file or directory\n"+
			"ls: cannot access '/root': No such file or directory\nls: cannot access '%s': No such file or directory\n/tmp:\nmissing\n/etc/passwd\n/usr/bin\n",
			os.Getuid(), name, os.Getenv("HOME"), directory))
	})

	t.Run("whitelist", func(t *testing.T) {
		writeFile(t, "devices/video0", "0")
		writeFile(t, "devices/video1", "1")
		writeFile(t, "devices/disk", "x")
		script := `cd ` + directory + `; ls -A . devices tree; cat devices/video*; echo changed > tree/visible`
		expectText(t, inSandbox(t, sandbox(`{"whitelist": ["%s/devices/video*", "%[1]s/tree", "%[1]s/missing", "/nonexistent/*"]}`, directory), script),
			".:\ndevices\ntree\n\ndevices:\nvideo0\nvideo1\n\ntree:\nkey\nsecret\nvisible\n01")
		checkFile(t, "tree/visible", "changed\n")
		writeFile(t, "tree/visible", "visible")
	})

	t.Run("home_directory", func(t *testing.T) {
		// If a part of it is available, programs can store files in it, but only in memory.
		home := cmp.Or(os.Getenv("HOME"), "/root") // It is unknown to services of the system.
		t.Setenv("HOME", home)
		project := home + "/pallium-test-project"
		writeFile(t, project+"/file", "project")
		t.Cleanup(func() { os.RemoveAll(project) })
		script := "cd; ls -A; stat --format %a .; echo new > new; cat new pallium-test-project/file; echo changed > pallium-test-project/file; mkdir ../new 2> /dev/null || echo unchangeable"
		expectText(t, inSandbox(t, sandbox(`{"whitelist": ["%s"]}`, project), script), "pallium-test-project\n700\nnew\nprojectunchangeable\n")
		checkFile(t, project+"/file", "changed\n")
		expectMissing(t, home+"/new")

		// The files of pallium remain hidden even if the whole directory is available. Those of other users can matter, too.
		available, user := home, ""
		if os.Getuid() == 0 {
			account := testerAccount(t)
			available, user = account.HomeDir, `"user": "tester", `
			succeedsCommand(t, "runuser", "--user", "tester", "--", "mkdir", "--parents", available+"/.cache/pallium", available+"/.config/pallium")
		}
		for _, name := range []string{".cache/pallium", ".config/pallium"} {
			path := available + "/" + name + "/pallium-test"
			writeFile(t, path, "secret")
			t.Cleanup(func() { os.Remove(path) })
		}
		script = "cd " + available + "; for path in .cache/pallium .config/pallium; do ls -A $path 2>&1 | sed 's/.*: //'; done; ls -Ad .config"
		profile := "{" + user + `"paths": {"whitelist": ["` + available + `"]}}`
		expectText(t, inSandbox(t, profile, script), strings.Repeat("Permission denied\n", 2)+".config\n")
		pallium(t, "exec", `{"sandbox": `+profile+`}`, "python3", "-c", exposeScript, available+"/.config", "pallium", "pallium-test").expect(t, 1, "",
			"Operation not permitted\n")
		if os.Getuid() != 0 { // The same applies to the directory with the sockets that control the sessions.
			directory := os.Getenv("XDG_RUNTIME_DIR")
			pallium(t, "exec", `{"sandbox": `+sandbox(`{"whitelist": ["%s"]}`, directory)+`}`, "python3", "-c", exposeScript, directory, "pallium", "sessions.lock").expect(t, 1, "",
				"Operation not permitted\n")
		}
		t.Run("missing", func(t *testing.T) { // A program cannot create them either. Otherwise, later sessions would use what it puts there.
			for _, name := range []string{".cache/pallium", ".config/pallium"} {
				path := available + "/" + name
				if err := os.Rename(path, path+"-original"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := errors.Join(os.RemoveAll(path), os.Rename(path+"-original", path)); err != nil {
						t.Error(err)
					}
				})
			}
			script := "cd " + available + "; for path in .cache/pallium .config/pallium; do mkdir -p $path/new 2>&1 | sed 's/.*: //'; done"
			expectText(t, inSandbox(t, "{"+user+`"paths": {"whitelist": ["`+available+`/.cache", "`+available+`/.config"]}}`, script), strings.Repeat("Permission denied\n", 2))
		})
		if os.Getuid() == 0 { // under sudo
			t.Setenv("SUDO_UID", testerAccount(t).Uid)
			expectText(t, inSandbox(t, sandbox(`{"whitelist": ["%s"]}`, available), script), ".config\n")
		}
	})

	t.Run("unchangeable", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("nothing restricts root")
		}
		// A program could prepare libraries or settings for the programs of root in these places. The first one takes the place of a directory of the host.
		rules := sandbox(`{"mode": "base", "whitelist": ["/bin", "/lib", "/lib64", "/usr", "/dev/null"], "bind": [["/usr/new/file", "%s/single"], ["/host", "/"]]}`, directory)
		script := `for path in /new /usr/new/file2 /usr/new2 /etc/ld.so.preload /host/etc/new; do
				! mkdir -p $(dirname $path) || ! touch $path || echo $path
			done 2> /dev/null; ln -sfn /tmp /lib64 2> /dev/null || echo unchangeable; cat /usr/new/file /host` + directory + `/single`
		expectText(t, inSandbox(t, rules, script), "unchangeable\nsinglesingle")
	})

	t.Run("blacklist", func(t *testing.T) {
		// Files and directories, below a directory that is permitted, and one of the default directories
		rules := sandbox(`{"whitelist": ["%s/tree"], "blacklist": ["%[1]s/tree/secret", "%[1]s/tree/k*", "/tmp/nonexistent", "/usr/share", "/etc/ssl"]}`, directory)
		script := `cd ` + directory + `/tree; ls -A; cat visible; echo; stat --format '%a %F' secret key; for f in key secret/file; do cat $f 2>&1 || true; done
			ls secret /usr/share /etc/ssl 2>&1 || true; (echo x > key) 2>&1 | sed 's/.*: //'; rm key 2> /dev/null || echo not removed`
		want := "key\nsecret\nvisible\nvisible\n0 directory\n0 regular empty file\n"
		if os.Getuid() == 0 { // Root can open everything, but there is nothing.
			want += "cat: secret/file: No such file or directory\n/etc/ssl:\n\n/usr/share:\n\nsecret:\n"
		} else {
			want += "cat: key: Permission denied\ncat: secret/file: Permission denied\nls: cannot open directory '/etc/ssl': Permission denied\n" +
				"ls: cannot open directory '/usr/share': Permission denied\nls: cannot open directory 'secret': Permission denied\n"
		}
		expectText(t, inSandbox(t, rules, script), want+"Read-only file system\nnot removed\n")
		checkFile(t, "tree/key", "secret")

		// These are files of the host in a mount. The directories of the sandbox with the same paths remain, and so does the one to which
		// the link /var/run leads there.
		script = `stat --format '%a %n' /host/run/systemd /host/tmp; echo x > /run/new; echo x > /tmp/new; cat /run/new /tmp/new`
		expectText(t, inSandbox(t, sandbox(`{"bind": [["/host", "/"]], "blacklist": ["/host/var/run/systemd", "/host/tm*"]}`), script),
			"0 /host/run/systemd\n0 /host/tmp\nx\nx\n")
		expectText(t, inSandbox(t, sandbox(`{"bind": [["/host", "/"]], "blacklist": ["/host/*"]}`), "stat --format '%a %n' /host/home /host/run /host/tmp /host/var; ls -d /host/usr/bin /run /tmp"),
			"0 /host/home\n0 /host/run\n0 /host/tmp\n0 /host/var\n/host/usr/bin\n/run\n/tmp\n")

		// the test test_blacklist of the Python version
		got := pallium(t, "exec", `{"sandbox": {"paths": {"mode": "base", "blacklist": ["/tmp"], "whitelist": ["/*"]}}}`, "ls", "/tmp")
		got.expect(t, 2, "", "ls: cannot access '/tmp': No such file or directory\n")
		expectText(t, inSandbox(t, sandbox(`{"mode": "base", "blacklist": ["/tmp"], "whitelist": ["/*"]}`), "cat "+host+"; ls -d /opt /home /var/lib"), "host/home\n/opt\n/var/lib\n")
	})

	t.Run("base_mode", func(t *testing.T) { // the test test_minimal_filesystem of the Python version
		const paths = `{"mode": "base", "blacklist": ["/"], "whitelist": ["/usr", "/bin", "/lib64", "/lib", "/dev/null"]}`
		pallium(t, "exec", `{"sandbox": {"paths": `+paths+`}}`, "ls", "/tmp").expect(t, 2, "", "ls: cannot access '/tmp': No such file or directory\n")
		expectText(t, inSandbox(t, sandbox(paths), "ls -A / /dev; ls /proc/self/fd | wc -l; echo x > /dev/null; pwd"),
			"/:\nbin\ndev\nlib\nlib64\nproc\nusr\n\n/dev:\nnull\n4\n/\n")
		// Without any rule, there is nothing at all.
		pallium(t, "exec", `{"sandbox": {"paths": {"mode": "base"}}}`, "/bin/true").expect(t, 1, "",
			"Error: cannot start /bin/true: stat /bin/true: no such file or directory\n")
	})

	t.Run("bind", func(t *testing.T) {
		rules := sandbox(`{"bind": [["/data", "%s/tree"], ["/pallium-test", "%[1]s/single"], ["/etc/hosts", "single"], ["%[1]s", "/usr/share"]]}`, directory)
		script := `cat /data/visible /pallium-test /etc/hosts; echo; ls -d ` + directory + `/doc; echo changed > /pallium-test; ls /opt 2> /dev/null || echo missing`
		expectText(t, inSandbox(t, rules, script), "visiblesinglesingle\n"+directory+"/doc\nmissing\n")
		checkFile(t, "single", "changed\n")
		writeFile(t, "single", "single")
		pallium(t, "exec", `{"sandbox": {"paths": {"bind": [["/x", "/nonexistent"]]}}}`, "true").expect(t, 1, "",
			"Error: cannot restrict the file system: cannot mount /nonexistent at /x: open /nonexistent: no such file or directory\n")
	})

	t.Run("missing_target", func(t *testing.T) { // the test test_mount of the Python version
		for _, target := range []string{"/pallium-test", "/doesnotexist/pallium-test", "/etc/pallium-test", "/etc/x/pallium-test", "/usr/x/pallium-test"} {
			expectText(t, inSandbox(t, sandbox(`{"bind": [["%s", "%s/single"]]}`, target, directory), "cat "+target+"; echo; ls /usr/bin/env /etc/passwd"),
				"single\n/etc/passwd\n/usr/bin/env\n")
			if os.Getuid() == 0 && strings.HasPrefix(target, "/usr") {
				// Root can create the mount point on the host, where it remains.
				if err := errors.Join(os.Remove(target), os.Remove(filepath.Dir(target))); err != nil {
					t.Error(err)
				}
			}
			expectMissing(t, target)
			if parent := filepath.Dir(target); parent != "/" && parent != "/etc" {
				expectMissing(t, parent)
			}
		}
	})

	t.Run("fsmount", func(t *testing.T) {
		rules := sandbox(`{"fsmount": [["/scratch", "tmpfs"], ["/usr/share", "tmpfs"], ["/var/new/mqueue", "mqueue"]]}`)
		script := `echo x > /scratch/file; cat /scratch/file; ls -A /usr/share; stat --file-system --format %T /scratch /usr/share; ls -d /var/new/mqueue; stat --format %a /scratch`
		expectText(t, inSandbox(t, rules, script), "x\ntmpfs\ntmpfs\n/var/new/mqueue\n1777\n")
		pallium(t, "exec", `{"sandbox": {"paths": {"fsmount": [["/x", "nonexistent"]]}}}`, "true").expect(t, 1, "",
			"Error: cannot set up hop 0 (dummy): cannot create the namespaces: cannot mount nonexistent file system at /x: "+
				"the kernel does not support this type of file system: no such device\n")
	})

	t.Run("resolv_conf", func(t *testing.T) {
		const minimal = `"mode": "base", "whitelist": ["/usr", "/bin", "/lib", "/lib64"`
		writeFile(t, "resolv.conf", "# own")
		normal := inSandbox(t, "{}", "cat /etc/resolv.conf")
		expectText(t, inSandbox(t, sandbox("{}"), "cat /etc/resolv.conf"), normal)
		expectText(t, inSandbox(t, sandbox("{"+minimal+`, "/etc/resolv.conf"]}`), "cat /etc/resolv.conf; ls -A /etc"), normal+"resolv.conf\n")
		expectText(t, inSandbox(t, sandbox("{"+minimal+`]}`), "test -e /etc || echo missing"), "missing\n")
		expectText(t, inSandbox(t, sandbox(`{"bind": [["/etc/resolv.conf", "resolv.conf"]]}`), "cat /etc/resolv.conf"), "# own")
		expectText(t, inSandbox(t, sandbox(`{"blacklist": ["/etc/resolv.conf"]}`), "test -r /etc/resolv.conf && wc -c < /etc/resolv.conf || echo denied"), map[bool]string{true: "0\n", false: "denied\n"}[os.Getuid() == 0])
	})

	t.Run("workdir", func(t *testing.T) {
		pallium(t, "exec", `{"sandbox": {"paths": {}, "workdir": "/usr/bin"}}`, "pwd").expect(t, 0, "/usr/bin\n", "")
		// The current directory exists only on the host. If it is part of the profile, this is an error.
		got := runCommand(t, exec.Command("pallium", "exec", `{"sandbox": {"paths": {}}}`, "pwd"), "")
		if got.status != 0 || got.stdout != "/\n" || !strings.Contains(got.stderr, "The program starts in the root directory") || !strings.Contains(got.stderr, directory) {
			t.Errorf("got %+v", got)
		}
		pallium(t, "exec", `{"sandbox": {"paths": {}, "workdir": ""}}`, "pwd").expect(t, 1, "",
			"Error: cannot change to the working directory "+directory+": no such file or directory\n")
		virtualUser(t, "worker")
		profile := `{"sandbox": {"virtuser": "worker", "workdir": "/tmp"}}`
		pallium(t, "exec", profile, "pwd").expect(t, 0, "/tmp\n", "")
		// The programs of the user control this directory, so root starts elsewhere.
		pallium(t, "exec", "--root", profile, "pwd").expect(t, 0, "/\n", "")
		// In the other namespaces, the directory does not have to exist.
		pallium(t, "exec", "--namespace", "0", `{"chain": [{"type": "dummy"}, {"type": "dummy"}], "sandbox": {"virtuser": "worker", "workdir": "/home/worker"}}`,
			"pwd").expect(t, 0, directory+"\n", "")
	})

	t.Run("invalid", func(t *testing.T) {
		pallium(t, "exec", `{"sandbox": {"paths": {"blacklist": ["/proc"]}}}`, "true").expect(t, 1, "",
			"Error: cannot restrict the file system: /proc and the directories of the processes in it cannot be excluded or replaced. There are only those of the sandbox\n")
	})

	t.Run("warning", func(t *testing.T) {
		const message = "The programs run as root, so the sandbox does not protect the system from them."
		for sandbox, isAffected := range map[string]bool{`{"paths": {}}`: true, `{}`: false, `{"unpriv_user_ns": false}`: false} {
			got := runCommand(t, exec.Command("pallium", "exec", `{"sandbox": `+sandbox+`}`, "true"), "")
			if want := isAffected && os.Getuid() == 0; got.status != 0 || strings.Contains(got.stderr, message) != want {
				t.Errorf("%s: got %+v, want a warning: %t", sandbox, got, want)
			}
		}
	})
}

// exposeScript reads an excluded file in a directory that programs can change. In a mount namespace of its own, a program can remove
// the root directory of the sandbox, and rename the file then, because it is no longer the place of a mount there. Nothing covers it
// in a second mount of the directory. The arguments are the directory and the name of what is excluded in it, and possibly the path
// of a file in there. The number of the system call pivot_root is that for amd64.
const exposeScript = `import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
def call(function, *arguments):
    if function(*arguments) < 0: sys.exit(os.strerror(ctypes.get_errno()))
def mount(source, target, kind, flags): call(libc.mount, source.encode(), target.encode(), kind, flags, None)
(top, name), user, group = sys.argv[1:3], os.getuid(), os.getgid()
call(libc.unshare, 0x10020000)
for file, content in ("setgroups", "deny"), ("uid_map", "0 %d 1" % user), ("gid_map", "0 %d 1" % group):
    with open("/proc/self/" + file, "w") as f: f.write(content)
os.mkdir("/tmp/new")
mount("x", "/tmp/new", b"tmpfs", 0)
for directory in top + "/own", "/tmp/new/own", "/tmp/new/old": os.mkdir(directory)
mount(top + "/own", "/tmp/new/own", None, 0x1000)
directory = os.open(top, os.O_RDONLY)
os.chdir("/tmp/new")
call(libc.syscall, 155, b".", b"old")
call(libc.umount2, b"/old", 2)
os.rename(name, "own/" + name, src_dir_fd=directory, dst_dir_fd=directory)
print(open("/".join(["/own"] + sys.argv[2:])).read(), end="")`

// excludedFiles creates a directory with files that programs can change, and returns its path. The last result is a property for
// the sandbox that makes the programs run as the owner of the files.
func excludedFiles(t *testing.T) (directory, user string) {
	t.Helper()
	directory = t.TempDir()
	for _, name := range []string{"visible", "key", "a/b/secret", "a/b/visible", "hidden/file"} {
		writeFile(t, directory+"/tree/"+name, name)
	}
	if err := os.Symlink("a/b/secret", directory+"/tree/link"); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		return directory, ""
	}
	// Nothing restricts root in a sandbox.
	succeedsCommand(t, "chown", "-R", "tester:", directory+"/tree")
	succeedsCommand(t, "chmod", "755", directory, filepath.Dir(directory))
	return directory, `"user": "tester", `
}

func succeedsCommand(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %q: %s (%v)", name, args, out, err)
	}
}

// TestExcludedFiles checks that programs cannot get access to files that the profile excludes by changing other files, neither in
// the same session nor in a later one.
func TestExcludedFiles(t *testing.T) {
	directory, user := excludedFiles(t)
	tree := directory + "/tree"
	const rules = `"blacklist": ["%s/tree/key", "%[1]s/tree/hidden", "%[1]s/tree/a/b/secret"]`
	sandbox := func(rules string) string {
		return "{" + user + `"paths": {` + strings.ReplaceAll(rules, "%[1]s", "%s") + "}}"
	}
	fill := func(text string) string { return strings.ReplaceAll(text, "%s", directory) }
	profile := fill(sandbox(`"whitelist": ["%s/tree"], ` + rules))
	with := func(property string) string { return strings.Replace(profile, `"paths"`, property+`, "paths"`, 1) }
	unchanged := func(t *testing.T) {
		t.Helper()
		for _, name := range []string{"key", "a/b/secret", "hidden/file"} {
			checkFile(t, tree+"/"+name, name)
		}
	}

	t.Run("rename", func(t *testing.T) {
		// The kernel protects the places of the mounts, and those in the directories between them.
		script := "cd " + tree + `; try() { if "$@" 2> error; then echo "possible: $*"; else sed 's/.*: //' error; fi; }
			for file in key hidden a/b/secret a/b a; do try mv $file $file.new; done; for file in key hidden a/b/secret; do try rm -rf $file; done
			try cat a/b/secret; try ls hidden; mv visible moved; echo new > a/b/new; mv a/b/visible a/b/moved; ls -A . a/b; rm error`
		expectText(t, inSandbox(t, profile, script), strings.Repeat("Device or resource busy\n", 8)+strings.Repeat("Permission denied\n", 2)+
			".:\na\nerror\nhidden\nkey\nlink\nmoved\n\na/b:\nmoved\nnew\nsecret\n")
		unchanged(t)
		checkFile(t, tree+"/a/b/new", "new\n") // The other files are those of the host.
	})
	t.Run("bind", func(t *testing.T) {
		script := `cat /data/key /data/a/b/secret 2>&1 | sed 's/.*: //'; ls /data/hidden 2>&1 | sed 's/.*: //'; mv /data/a /data/new 2>&1 | sed 's/.*: //'; cat /data/a/b/moved`
		expectText(t, inSandbox(t, fill(sandbox(`"bind": [["/data", "%s/tree"]], `+rules)), script),
			strings.Repeat("Permission denied\n", 3)+"Device or resource busy\na/b/visible")
		unchanged(t)
	})
	t.Run("virtual home", func(t *testing.T) {
		// The path is the one that programs see. A file with the same path on the host does not matter.
		home := virtualUser(t, "excluding") + "/home"
		const properties = `"virtuser": {"name": "excluding", "skeleton": false}`
		inSandbox(t, "{"+user+properties+"}", "mkdir hidden; for path in visible key hidden/file; do echo $path > $path; done")
		script := `cat visible; for path in key hidden/file; do cat $path 2>&1 | sed 's/.*: //'; done; mv key new 2>&1 | sed 's/.*: //'`
		excluding := "{" + user + properties + `, "paths": {"blacklist": ["/home/excluding/key", "/home/excluding/hid*"]}}`
		expectText(t, inSandbox(t, excluding, script), "visible\n"+strings.Repeat("Permission denied\n", 2)+"Device or resource busy\n")

		// Without this rule, a program can prepare the next session. The link only leads to the file in the sandbox.
		inSandbox(t, "{"+user+properties+"}", "mv key .new; ln -s /home/excluding/.new key")
		pallium(t, "exec", fmt.Sprintf(`{"sandbox": %s}`, excluding), "true").expect(t, 1, "", fmt.Sprintf("Error: cannot restrict the file system: "+
			"%s/key is a symbolic link, and the programs in the sandbox could change where it leads. Use the path %[1]s/.new instead\n", home))
		for _, link := range []string{"true", "ln -s /nowhere key"} {
			inSandbox(t, "{"+user+properties+"}", "rm -f key; "+link)
			got := runCommand(t, exec.Command("pallium", "exec", fmt.Sprintf(`{"sandbox": %s}`, excluding), "cat", ".new"), "")
			if got.status != 0 || got.stdout != "key\n" || !strings.Contains(got.stderr, "The sandbox does not exclude /home/excluding/key, because there is no such file.") {
				t.Errorf("%s: got %+v, want a warning", link, got)
			}
		}
	})
	t.Run("etc", func(t *testing.T) {
		expectText(t, inSandbox(t, profile, `(echo x > /etc/resolv.conf) 2>&1 | sed 's/.*: //'; (echo x > /etc/new) 2>&1 | sed 's/.*: //'`), strings.Repeat("Read-only file system\n", 2))
	})
	t.Run("link", func(t *testing.T) {
		for rules, want := range map[string]string{
			`"whitelist": ["%s/tree"], "blacklist": ["%s/tree/link"]`:                     "",
			`"whitelist": ["%s/tree"], "bind": [["/data", "%s/tree/link"]]`:               "",
			`"whitelist": ["%s/tree", "%s/tree/link"]`:                                    "",
			`"whitelist": ["%s/tree"], "blacklist": ["%s/tree/l*", "%s/tree/a/b/secret"]`: "Permission denied\n",
			`"whitelist": ["%s/tree/link"]`:                                               "a/b/secret",
			`"bind": [["/data", "%s/tree/link"]]`:                                         "No such file or directory\n",
		} {
			got := pallium(t, "exec", fmt.Sprintf(`{"sandbox": %s}`, fill(sandbox(rules))), "sh", "-c", "cat "+tree+"/link 2>&1 | sed 's/.*: //'")
			if want == "" {
				got.expect(t, 1, "", fill("Error: cannot restrict the file system: %s/tree/link is a symbolic link, and the programs in the sandbox could "+
					"change where it leads. Use the path %s/tree/a/b/secret instead\n"))
			} else {
				got.expect(t, 0, want, "")
			}
		}
	})
	t.Run("missing", func(t *testing.T) {
		got := runCommand(t, exec.Command("pallium", "exec", fmt.Sprintf(`{"sandbox": %s}`, fill(sandbox(`"whitelist": ["%s/tree"], "blacklist": ["%s/tree/missing"]`))), "true"), "")
		if want := "The sandbox does not exclude " + tree + "/missing, because there is no such file."; got.status != 0 || !strings.Contains(got.stderr, want) {
			t.Errorf("got %+v, want the warning %q", got, want)
		}
	})
	t.Run("mount namespace", func(t *testing.T) {
		// Without this restriction, programs could read the files. In the last case, a mount of the profile covers the file.
		for sandbox, path := range map[string][]string{
			profile:                         {tree + "/a/b", "secret"},
			with(`"unpriv_user_ns": false`): {tree + "/a/b", "secret"},
			fill(sandbox(`"whitelist": ["%s/tree"], "blacklist": ["%s/tree/a/b/secret"], "bind": [["%s/tree/a", "/usr/share"]]`)): {tree, "a", "b/secret"},
		} {
			got := pallium(t, append([]string{"exec", fmt.Sprintf(`{"sandbox": %s}`, sandbox), "python3", "-c", exposeScript}, path...)...)
			got.expect(t, 1, "", "Operation not permitted\n")
		}
		unchanged(t)
		expectMissing(t, tree+"/a/b/own")

		// All others remain possible. If there is nothing to protect, this one is, too.
		expectText(t, inSandbox(t, profile, "unshare --user --map-root-user --pid --net --ipc --uts --cgroup --fork id --user"), "0\n")
		expectText(t, inSandbox(t, fill(sandbox(`"whitelist": ["%s/tree"], "blacklist": ["/etc/ssh"]`)), "unshare --user --mount echo possible"), "possible\n")

		// It is possible to turn this off. Then, there are warnings.
		got := runCommand(t, exec.Command("pallium", "exec", fmt.Sprintf(`{"sandbox": %s}`, with(`"unpriv_user_ns": true`)), "python3", "-c", exposeScript, tree+"/a/b", "secret"), "")
		if got.status != 0 || got.stdout != "a/b/secret" ||
			!strings.Contains(got.stderr, fill("Programs can get access to files that are excluded, such as %s/tree/key.")) ||
			!strings.Contains(got.stderr, fill("%s/tree/a/b/secret, which the profile excludes, is now at %s/tree/a/b/own/secret.")) {
			t.Errorf("got %+v, want access and two warnings", got)
		}
	})
	t.Run("browser", func(t *testing.T) {
		// Chromium has a sandbox of its own, and does not start if it cannot create user, process and network namespaces for it.
		f := startPallium(t, "exec", fmt.Sprintf(`{"sandbox": %s}`, with(`"virtuser": "$tmp"`)),
			"chromium", "--headless", "--disable-gpu", "--dump-dom", "data:text/html,<p>works</p>")
		t.Cleanup(f.end)
		f.patience = desktopTime
		f.waitForText("<p>works</p>")
	})
}

// TestUserNamespaceFilter prevents programs from creating user namespaces.
func TestUserNamespaceFilter(t *testing.T) {
	const (
		create  = "unshare --user true && echo possible"
		profile = `{"sandbox": {"unpriv_user_ns": %t}, "run": {"command": "echo ready; exec sleep 1201"}}`
	)
	pallium(t, "exec", `{"sandbox": {"unpriv_user_ns": true}}`, "sh", "-c", create).expect(t, 0, "possible\n", "")
	addProfile(t, "filter", fmt.Sprintf(profile, false))
	f := startWaiting(t, "filter")
	defer f.end()

	// This applies to all programs in the sandbox, whoever starts them.
	for _, options := range [][]string{{}, {"--root"}} {
		args := append(append([]string{"exec"}, options...), "filter", "sh", "-c")
		pallium(t, append(args, create)...).expect(t, 1, "", "unshare: unshare failed: Operation not permitted\n")
		pallium(t, append(args, "nsenter --target $$ --net true")...).expect(t, 1, "", "nsenter: reassociate to namespace 'ns/net' failed: Operation not permitted\n")
	}
	// Python calls clone directly, with the numbers for amd64 and the flag CLONE_NEWUSER. The last call is clone3.
	const script = `import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
def call(*arguments):
    result = libc.syscall(*arguments)
    if result == 0: os._exit(0)
    print(os.strerror(ctypes.get_errno()) if result < 0 else "possible")
call(56, 0x10000000 | 17, 0, 0, 0, 0)
call(56, 17, 0, 0, 0, 0)
call(435, 0, 0)
call(0x40000000 | 272, 0x10000000)
import threading; threading.Thread(target=print, args=("thread",)).start()`
	expectText(t, execIn(t, "filter", "python3 -c '"+script+"'"), "Operation not permitted\npossible\nFunction not implemented\nOperation not permitted\nthread\n")

	// Apart from this, programs behave as usual.
	expectText(t, execIn(t, "filter", "ls /proc/self/fd | wc -l; grep -E 'NoNewPrivs|Seccomp:' /proc/self/status | tr -s '\\t' ' '; cat /proc/$$/cmdline | tr '\\0' ' ' | cut -c1-6"),
		"4\nNoNewPrivs: 1\nSeccomp: 2\nsh -ec\n")
	pallium(t, "exec", "filter", "sh", "-c", "exit 9").expect(t, 9, "", "")
	pallium(t, "exec", "filter", "sh", "-c", "kill -KILL $$").expect(t, 137, "", "")
	pallium(t, "exec", "filter", "nonexistent-program").expect(t, 1, "", "Error: cannot start nonexistent-program: search in PATH: no such file or directory\n")
	program := addProgram(t, "exit 0")
	writeFile(t, program, "#!/nonexistent/interpreter\n")
	pallium(t, "exec", "filter", program).expect(t, 1, "",
		"Error: cannot start "+program+": its interpreter or dynamic linker is missing: no such file or directory\n")
	runCommand(t, palliumCommand("exec", "filter", "cat"), "input").expect(t, 0, "input", "")
	t.Run("terminal", func(t *testing.T) {
		u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
		f := startProcess(t, palliumCommand("exec", "filter", "sh", "-c", "test -t 0 && test -t 1 && stty size; echo waiting; exec sleep 1202"), u.use)
		u.expect("31 99\r\nwaiting")
		u.enter("\x03")
		if status := f.wait(); status != 130 {
			t.Errorf("got the status %d after Ctrl+C", status)
		}
	})
	t.Run("virtual user", func(t *testing.T) {
		virtualUser(t, "filtered")
		expectText(t, inSandbox(t, `{"virtuser": "filtered", "unpriv_user_ns": false}`, "whoami; pwd; unshare --user true 2>&1 || true"),
			"filtered\n/home/filtered\nunshare: unshare failed: Operation not permitted\n")
	})

	// Of the programs above, some have not even started. The session must not wait for the end of any of them.
	start := time.Now()
	f.end()
	if waited := time.Since(start); waited > 4*time.Second {
		t.Errorf("the session has ended only after %v", waited)
	}
}

// TestKeyrings checks that programs in a sandbox cannot use the keys that the kernel stores for the user, for example those of
// Kerberos. They do not belong to any namespace, and the programs have the same user ID, or inherit the access.
func TestKeyrings(t *testing.T) {
	// Only this thread, and the programs that it starts, use the new keyring. Because of the lock, the thread ends after the test.
	runtime.LockOSThread()
	if _, err := unix.KeyctlInt(unix.KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	for description, keyring := range map[string]int{"pallium-session": unix.KEY_SPEC_SESSION_KEYRING, "pallium-user": unix.KEY_SPEC_USER_KEYRING} {
		key, err := unix.AddKey("user", description, []byte("secret"), keyring)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.KeyctlInt(unix.KEYCTL_UNLINK, key, keyring, 0, 0)
	}
	// This is how a program can get the keys. The numbers are those for amd64.
	const script = `import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
def call(*arguments):
    result = libc.syscall(*[ctypes.c_long(a) if isinstance(a, int) else a for a in arguments])
    return result if result >= 0 else os.strerror(ctypes.get_errno())
def find(keyring, name):
    key, content = call(250, 10, keyring, b"user", name, 0), ctypes.create_string_buffer(100)
    print(call(250, 11, key, content, 100, 0) and content.value.decode() if isinstance(key, int) else key)
find(-3, b"pallium-session")
for line in open("/proc/keys"):
    if " _uid.%d" % os.getuid() in line:
        call(250, 8, int(line.split()[0], 16), -2)
find(-2, b"pallium-user")
key = call(249, b"user", b"pallium-session", None, 0)
print("found" if isinstance(key, int) else key)
key = call(248, b"user", b"pallium-new", b"x", 1, -2)
print("created" if isinstance(key, int) else key)`
	expectText(t, inSandbox(t, "{}", "python3 -c '"+script+"'"), "secret\nsecret\nfound\ncreated\n")
	sandboxes := []string{`{"virtuser": "$tmp"}`, `{"paths": {}}`, `{"unpriv_user_ns": false}`}
	if os.Getuid() == 0 {
		sandboxes = append(sandboxes, `{"user": "tester"}`, `{"user": "tester", "unpriv_user_ns": false}`)
	}
	for _, sandbox := range sandboxes {
		t.Run(sandbox, func(t *testing.T) {
			expectText(t, inSandbox(t, sandbox, "python3 -c '"+script+"'"), strings.Repeat("Function not implemented\n", 4))
		})
	}
}

// TestRealUser runs programs as another user of the system.
func TestRealUser(t *testing.T) {
	if os.Getuid() != 0 {
		pallium(t, "exec", `{"sandbox": {"user": "root"}}`, "true").expect(t, 1, "", "Error: invalid profile: sandbox.user: requires root privileges\n")
		return
	}
	account, err := user.Lookup("tester")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	writeFile(t, directory+"/secret", "secret")
	if err := errors.Join(os.Chmod(directory+"/secret", 0o600), os.Chmod(filepath.Dir(directory), 0o755), os.Chmod(directory, 0o755)); err != nil {
		t.Fatal(err)
	}
	addProfile(t, "real", `{"sandbox": {"user": "tester"}, "run": {"command": "echo ready; exec sleep 1203"}}`)
	f := startWaiting(t, "real")
	defer f.end()

	t.Run("identity", func(t *testing.T) {
		expectText(t, execIn(t, "real", `id; pwd; echo "$HOME,$USER,$LOGNAME,$SHELL,$XDG_RUNTIME_DIR"; grep -E 'NoNewPrivs|Cap(Inh|Prm|Eff|Amb)' /proc/self/status | tr -s '\t' ' '`),
			identityOf(t, "tester")+account.HomeDir+"\n"+account.HomeDir+",tester,tester,/bin/bash,\n"+
				"CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapAmb: 0000000000000000\nNoNewPrivs: 1\n")
		// The command of the profile runs as this user, too.
		expectText(t, execIn(t, "real", "ps -o user= -C sleep"), "tester\n")
		// This user is a member of further groups.
		expectText(t, inSandbox(t, `{"user": "syslog"}`, "id"), identityOf(t, "syslog"))
	})
	t.Run("isolation", func(t *testing.T) {
		for _, command := range []string{
			"cat " + directory + "/secret", "cat /etc/shadow", "touch /etc/changed", "sudo --non-interactive true", "umount /proc", "mount -t tmpfs x /mnt",
			"hostname changed", "ip link set lo down", "nsenter --target 1 --net true", "ls /proc/1/root/", "kill -TERM 1", "ls /etc/pallium/virtuser",
		} {
			if got := pallium(t, "exec", "real", "sh", "-c", command); got.status == 0 || got.stdout != "" || strings.HasPrefix(got.stderr, "Error: ") {
				t.Errorf("%s: got %+v", command, got)
			}
		}
		pallium(t, "exec", `{"sandbox": {"user": "tester", "workdir": "/root"}}`, "true").expect(t, 1, "",
			"Error: cannot change to the working directory /root: permission denied\n")
		// The user is only a default.
		pallium(t, "exec", "--root", "real", "sh", "-c", "id --user; cat "+directory+"/secret").expect(t, 0, "0\nsecret", "")
	})
	t.Run("virtual user", func(t *testing.T) {
		home := virtualUser(t, "both") + "/home"
		sandbox := `{"user": "tester", "virtuser": "both"}`
		want := fmt.Sprintf("both\n%s\n/home/both\nboth\n.bash_logout\n.bashrc\n.profile\n", account.Uid)
		expectText(t, inSandbox(t, sandbox, "whoami; id --user; pwd; stat --format %U . ; ls -A; echo x > new; ls "+account.HomeDir+" 2> /dev/null && echo visible || true"), want)
		for _, name := range []string{"", "/new", "/.profile"} {
			if owner := ownerOfFile(t, home+name); strconv.Itoa(owner) != account.Uid {
				t.Errorf("%s belongs to the user %d", home+name, owner)
			}
		}
		pallium(t, "exec", `{"sandbox": {"virtuser": "both", "user": "nobody"}}`, "true").expect(t, 1, "", fmt.Sprintf("Error: cannot prepare the home directory of the virtual "+
			"user \"both\": %s belongs to the user with the ID %s, and not to the one who runs the programs, with the ID 65534\n", home, account.Uid))
		expectText(t, inSandbox(t, `{"user": "tester", "virtuser": "$tmp"}`, "whoami; stat --format %U . .profile; echo x > new; cat new"), "tmp\ntmp\ntmp\nx\n")
	})
	t.Run("skeleton", func(t *testing.T) {
		// It belongs to the user, who must not get access to the files of others in this way.
		writeFile(t, directory+"/skeleton/.config/program", "settings")
		if err := os.Symlink("../secret", directory+"/skeleton/link"); err != nil {
			t.Fatal(err)
		}
		home := virtualUser(t, "curious") + "/home"
		for _, name := range []string{"curious", "$tmp"} {
			got := pallium(t, "exec", fmt.Sprintf(`{"sandbox": {"user": "tester", "virtuser": {"name": "%s", "skeleton": "%s/skeleton"}}}`, name, directory), "true")
			if got.status != 1 || !strings.Contains(got.stderr, "/skeleton/link: permission denied") {
				t.Errorf("%s: got %+v", name, got)
			}
		}
		expectMissing(t, home)
		gid, err := strconv.Atoi(account.Gid)
		if err := errors.Join(err, os.Chown(directory+"/secret", 0, gid), os.Chmod(directory+"/secret", 0o640)); err != nil {
			t.Fatal(err)
		}
		expectText(t, inSandbox(t, fmt.Sprintf(`{"user": "tester", "virtuser": {"name": "$tmp", "skeleton": "%s/skeleton"}, "paths": {"bind": [["/home/tmp/.config/new/file", "/etc/hostname"]]}}`, directory),
			"cat link .config/program; echo; stat --format %U .config .config/new .config/program; echo x > .config/new/file2"), "secretsettings\ntmp\ntmp\ntmp\n")
	})
	t.Run("terminal", func(t *testing.T) {
		u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
		f := startProcess(t, palliumCommand("exec", "real", "sh", "-c", "stat --format %U $(tty); echo open > $(tty); read line; echo got-$line"), u.use)
		u.expect("tester\r\nopen")
		u.enter("input\r")
		u.expect("got-input")
		if status := f.wait(); status != 0 {
			t.Errorf("got the status %d", status)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		pallium(t, "exec", `{"sandbox": {"user": "nonexistent"}}`, "true").expect(t, 1, "",
			"Error: cannot find the user \"nonexistent\": user: unknown user nonexistent\n")
	})
	t.Run("root", func(t *testing.T) { // This confirms that the user knows what they are doing.
		got := runCommand(t, exec.Command("pallium", "exec", `{"sandbox": {"user": "root", "paths": {}}}`, "id", "--user"), "")
		if got.status != 0 || got.stdout != "0\n" || strings.Contains(got.stderr, "run as root") {
			t.Errorf("got %+v", got)
		}
	})
}
