package netns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/terminal"
)

func TestMain(m *testing.M) {
	reexec.Init()
	os.Exit(m.Run())
}

func init() {
	// This role starts programs like an init process, but without namespaces, which not all systems allow. In contrast to
	// an init process, it must not signal all other processes. It needs a process of its own, because it collects all ended
	// processes. With the argument "guest", it uses the wrapper for programs on gVisor, but on the kernel of the host.
	reexec.Register("test-server", func(args []string) int {
		unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
		conn, err := ipc.Inherited()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		discardSignals()
		s := newServer(false, Restrictions{
			DisableUserNamespaces: slices.Contains(args, "restricted"), DisableKeyrings: slices.Contains(args, "without keyrings"),
			NoNewPrivileges: slices.Contains(args, "without keyrings"), DisableMountNamespaces: slices.Contains(args, "without mount namespaces"),
		})
		if slices.Contains(args, "guest") {
			if err := useWrappers(s); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		var clients sync.WaitGroup
		for {
			files, err := conn.Receive(new(controlRequest), 1)
			if err != nil {
				clients.Wait()
				killDescendants(s)
				s.reports.Wait() // The init process does the same.
				return 0
			}
			client, err := ipc.FromFile(files[0])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			clients.Go(func() { s.serve(client) })
		}
	})
}

func init() {
	// This role starts a program while its main goroutine runs on the main thread, and fails if the program starts there as well.
	const role = "test-fork"
	if slices.Contains(os.Args, role) {
		runtime.LockOSThread() // During the initialization, this keeps the main goroutine on the main thread.
	}
	reexec.Register(role, func([]string) int {
		s := newServer(false, Restrictions{})
		runtime.UnlockOSThread()
		program, err := s.fork("/bin/true", []string{"true"}, &syscall.ProcAttr{}, func() error {
			if unix.Gettid() == unix.Getpid() {
				return errors.New("the program starts on the main thread")
			}
			return nil
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		<-program.done
		return 0
	})

	// This one prints how often the server has collected garbage before and after the last of the given number of starts.
	reexec.Register("test-garbage", func([]string) int {
		s := newServer(false, Restrictions{})
		for i := range startsPerCollection {
			if i == startsPerCollection-1 {
				fmt.Print(collections(), " ")
			}
			program, err := s.fork("/bin/true", []string{"true"}, &syscall.ProcAttr{}, func() error { return nil })
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			<-program.done
		}
		fmt.Print(collections())
		return 0
	})
}

func collections() uint32 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.NumGC
}

// killDescendants replaces the end of the PID namespace. All orphans are children of the server, because it is a
// subreaper.
func killDescendants(s *server) {
	for s.collect() {
		files, _ := filepath.Glob("/proc/self/task/*/children")
		for _, file := range files {
			children, _ := os.ReadFile(file)
			for _, child := range strings.Fields(string(children)) {
				if pid, err := strconv.Atoi(child); err == nil {
					unix.Kill(pid, unix.SIGKILL)
				}
			}
		}
		time.Sleep(time.Millisecond)
	}
}

// startServer returns a set of namespaces that can only start programs. The arguments are those of the role.
func startServer(t *testing.T, args ...string) *Namespace {
	t.Helper()
	conn, file, err := ipc.Pair()
	if err != nil {
		t.Fatal(err)
	}
	cmd := reexec.Command("test-server", args...)
	cmd.ExtraFiles = []*os.File{file}
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1") // as on a computer with a single processor
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	file.Close()
	t.Cleanup(func() {
		conn.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("the server has failed: %v", err)
		}
	})
	return &Namespace{control: conn}
}

// forEachServer runs a test with a server that starts programs directly, with one that starts pallium in their place, which
// becomes the program, and with one that starts them through the wrapper for gVisor. There must be no difference.
func forEachServer(t *testing.T, test func(t *testing.T, n *Namespace)) {
	t.Run("direct", func(t *testing.T) { test(t, startServer(t)) })
	t.Run("restricted", func(t *testing.T) { test(t, startServer(t, "restricted")) })
	t.Run("guest", func(t *testing.T) { test(t, startServer(t, "guest")) })
}

// startProgramWithOutput starts a program and returns its standard output.
func startProgramWithOutput(t *testing.T, n *Namespace, program Program) (*Process, *os.File) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { read.Close() })
	program.Stdout, program.Stderr = write, os.Stderr
	if program.Env == nil {
		program.Env = os.Environ()
	}
	process, err := n.Start(t.Context(), program)
	write.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { process.Close() })
	return process, read
}

// run returns the output and the status of a program.
func run(t *testing.T, n *Namespace, program Program) (string, syscall.WaitStatus) {
	t.Helper()
	process, output := startProgramWithOutput(t, n, program)
	content, err := io.ReadAll(output)
	if err != nil {
		t.Fatal(err)
	}
	status, err := process.Wait()
	if err != nil {
		t.Fatal(err)
	}
	return string(content), status
}

func readLine(t *testing.T, file *os.File) string {
	t.Helper()
	var line []byte
	buffer := make([]byte, 1)
	for {
		if _, err := file.Read(buffer); err != nil {
			t.Fatalf("got %q and the error %v, want a line", line, err)
		}
		if buffer[0] == '\n' {
			return string(line)
		}
		line = append(line, buffer[0])
	}
}

// readPID reads a process ID that the program has printed.
func readPID(t *testing.T, file *os.File) int {
	t.Helper()
	pid, err := strconv.Atoi(readLine(t, file))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Kill(pid, unix.SIGKILL) })
	return pid
}

func waitForEnd(t *testing.T, pid int) {
	t.Helper()
	for range 500 {
		if unix.Kill(pid, 0) == unix.ESRCH {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("process %d still runs", pid)
}

func TestProgram(t *testing.T) { forEachServer(t, testProgram) }

func testProgram(t *testing.T, n *Namespace) {
	directory := t.TempDir()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	write.WriteString("extra")
	write.Close()
	defer read.Close()
	for _, test := range []struct {
		name    string
		program Program
		want    string
		status  syscall.WaitStatus
	}{
		{
			name:    "arguments",
			program: Program{Args: []string{"/bin/sh", "-c", `printf '<%s>' "$@"`, "sh", "a b", "", "\xff\x01", "ä"}},
			want:    "<a b><><\xff\x01><ä>",
		},
		{
			name:    "environment",
			program: Program{Args: []string{"/bin/sh", "-c", `printf '%s %s' "$A" "${HOME-unset}"`}, Env: []string{"A=\xfe=b"}},
			want:    "\xfe=b unset",
		},
		{name: "directory", program: Program{Args: []string{"/bin/sh", "-c", "pwd -P"}, Dir: directory}, want: directory + "\n"},
		{name: "no directory", program: Program{Args: []string{"/bin/sh", "-c", "pwd -P"}}, want: "/\n"},
		{name: "optional directory", program: Program{Args: []string{"/bin/sh", "-c", "pwd -P"}, Dir: directory, OptionalDir: true}, want: directory + "\n"},
		{name: "missing directory", program: Program{Args: []string{"/bin/sh", "-c", "pwd -P"}, Dir: directory + "/missing", OptionalDir: true}, want: "/\n"},
		{name: "exit status", program: Program{Args: []string{"sh", "-c", "exit 42"}}, status: 42 << 8},
		{name: "signal", program: Program{Args: []string{"sh", "-c", "kill -KILL $$"}}, status: syscall.WaitStatus(syscall.SIGKILL)},
		{name: "no input", program: Program{Args: []string{"cat"}}},
		{
			// There is no pipe behind ls, because the shell would have both ends of it open for a moment.
			name:    "extra files",
			program: Program{Args: []string{"sh", "-c", "cat <&4; ls /proc/$$/fd; exit"}, ExtraFiles: []*os.File{read, read}},
			want:    "extra0\n1\n2\n3\n4\n",
		},
		{
			name:    "session",
			program: Program{Args: []string{"sh", "-c", `read -r pid name state parent group session rest </proc/$$/stat; echo $((pid - group)) $((pid - session))`}},
			want:    "0 0\n",
		},
	} {
		got, status := run(t, n, test.program)
		if got != test.want || status != test.status {
			t.Errorf("%s: got %q with the status %x, want %q with the status %x", test.name, got, status, test.want, test.status)
		}
	}
}

func TestNoNewPrivileges(t *testing.T) { forEachServer(t, testNoNewPrivileges) }

func testNoNewPrivileges(t *testing.T, n *Namespace) {
	const script = `while read -r name value; do [ "$name" = NoNewPrivs: ] && echo $value; done </proc/$$/status`
	outside, _ := run(t, n, Program{Args: []string{"sh", "-c", script}})
	inside, _ := run(t, n, Program{Args: []string{"sh", "-c", script}, NoNewPrivileges: true})
	if inside != "1\n" {
		t.Errorf("got %q, want 1", inside)
	}
	// The setting must not affect other programs.
	if after, _ := run(t, n, Program{Args: []string{"sh", "-c", script}}); after != outside {
		t.Errorf("got %q for the next program, want %q", after, outside)
	}
}

func TestProgramDirectory(t *testing.T) { forEachServer(t, testProgramDirectory) }

func testProgramDirectory(t *testing.T, n *Namespace) {
	directory := t.TempDir()
	for _, test := range []struct{ requested, want string }{{directory, directory}, {directory + "/missing", "/"}, {"", "/"}} {
		process, err := n.Start(t.Context(), Program{Args: []string{"/bin/true"}, Dir: test.requested, OptionalDir: true})
		if err != nil {
			t.Fatal(err)
		}
		if process.Dir != test.want {
			t.Errorf("%q: the program has started in %q, want %q", test.requested, process.Dir, test.want)
		}
		process.Close()
	}

	t.Run("another user", func(t *testing.T) {
		if os.Getuid() != 0 {
			t.Skip("only root can start programs as another user")
		}
		const uid, gid, group = 1234, 1235, 1236
		private := t.TempDir()
		if err := errors.Join(os.Chmod(filepath.Dir(private), 0o755), os.Chown(private, 0, group)); err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			mode    fs.FileMode
			groups  []int
			allowed bool
		}{
			{0o700, []int{gid, group}, false}, {0o750, []int{gid, group}, true}, {0o750, []int{gid}, false}, {0o750, nil, false},
			{0o705, nil, true}, {0o744, []int{gid, group}, false},
		} {
			if err := os.Chmod(private, test.mode); err != nil {
				t.Fatal(err)
			}
			program := Program{Args: []string{"/bin/pwd"}, Dir: private, User: &User{UID: uid, GID: gid, Groups: test.groups}}
			process, err := n.Start(t.Context(), program)
			if want := "cannot change to the working directory " + private + ": permission denied"; test.allowed {
				if err != nil {
					t.Errorf("%v: %v", test, err)
				} else {
					process.Close()
				}
			} else if err == nil || err.Error() != want {
				t.Errorf("%v: got the error %v, want %q", test, err, want)
			}
			program.OptionalDir = true
			want := map[bool]string{true: private + "\n", false: "/\n"}[test.allowed]
			if got, status := run(t, n, program); got != want || status != 0 {
				t.Errorf("%v: got the directory %q (status %v), want %q", test, got, status, want)
			}
		}
	})
}

func TestProgramUmask(t *testing.T) { forEachServer(t, testProgramUmask) }

func testProgramUmask(t *testing.T, n *Namespace) {
	before, _ := run(t, n, Program{Args: []string{"sh", "-c", "umask"}})
	if got, _ := run(t, n, Program{Args: []string{"sh", "-c", "umask"}, Umask: new(0o135)}); got != "0135\n" {
		t.Errorf("got the umask %q, want 0135", got)
	}
	// The setting must not affect other programs.
	if after, _ := run(t, n, Program{Args: []string{"sh", "-c", "umask"}}); after != before {
		t.Errorf("got the umask %q for the next program, want %q", after, before)
	}
}

// TestMainThread checks that programs do not start on the main thread of the init process. In contrast to other threads, it would remain
// in the state that is meant for the program. Pallium opens the root directory of the namespaces through it, see [Namespace.OpenRoot].
func TestMainThread(t *testing.T) {
	cmd := reexec.Command("test-fork")
	// With a single thread for Go code, a new goroutine gets the thread of the one that waits for it.
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%s (%v)", out, err)
	}
}

// TestGarbage checks that the server collects garbage from time to time, but only between two starts, because Go would have to wait for
// the end of each start.
func TestGarbage(t *testing.T) {
	if out, err := reexec.Command("test-garbage").CombinedOutput(); err != nil || string(out) != "0 1" {
		t.Errorf("got %q (%v)", out, err)
	}
}

func TestProgramErrors(t *testing.T) { forEachServer(t, testProgramErrors) }

func testProgramErrors(t *testing.T, n *Namespace) {
	directory := t.TempDir()
	files := map[string]fs.FileMode{"plain": 0o644, "interpreter": 0o755, "invalid": 0o755}
	for name, mode := range files {
		content := map[string]string{"interpreter": "#!/nonexistent\n", "invalid": "\x00"}[name]
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name    string
		program Program
		want    string // DIR stands for the directory.
		wantIs  error
	}{
		{name: "no program", want: "cannot start a program without a name"},
		{name: "missing", program: Program{Args: []string{"nonexistent"}}, wantIs: fs.ErrNotExist,
			want: "cannot start nonexistent: search in PATH: no such file or directory"},
		{name: "missing path", program: Program{Args: []string{"/nonexistent"}}, wantIs: fs.ErrNotExist,
			want: "cannot start /nonexistent: stat /nonexistent: no such file or directory"},
		{name: "not executable", program: Program{Args: []string{"./plain"}, Dir: directory}, wantIs: fs.ErrPermission,
			want: "cannot start ./plain: exec DIR/plain: permission denied"},
		{name: "not executable in PATH", program: Program{Args: []string{"plain"}, Env: []string{"PATH=/nonexistent:" + directory + ":/bin"}},
			wantIs: fs.ErrPermission, want: "cannot start plain: exec DIR/plain: permission denied"},
		{name: "directory", program: Program{Args: []string{directory}}, wantIs: unix.EISDIR,
			want: "cannot start DIR: exec DIR: is a directory"},
		{name: "missing interpreter", program: Program{Args: []string{"interpreter"}, Env: []string{"PATH=" + directory}}, wantIs: fs.ErrNotExist,
			want: "cannot start DIR/interpreter: its interpreter or dynamic linker is missing: no such file or directory"},
		{name: "invalid format", program: Program{Args: []string{directory + "/invalid"}}, wantIs: unix.ENOEXEC,
			want: "cannot start DIR/invalid: exec format error"},
		{name: "missing working directory", program: Program{Args: []string{"true"}, Dir: "/nonexistent"}, wantIs: fs.ErrNotExist,
			want: "cannot change to the working directory /nonexistent: no such file or directory"},
		{name: "invalid working directory", program: Program{Args: []string{"true"}, Dir: directory + "/plain"}, wantIs: unix.ENOTDIR,
			want: "cannot change to the working directory DIR/plain: not a directory"},
	} {
		t.Run(test.name, func(t *testing.T) {
			process, err := n.Start(t.Context(), test.program)
			if err == nil {
				process.Close()
				t.Fatal("the program was started")
			}
			if got := strings.ReplaceAll(err.Error(), directory, "DIR"); got != test.want {
				t.Errorf("got the error %q, want %q", got, test.want)
			}
			if test.wantIs != nil && !errors.Is(err, test.wantIs) {
				t.Errorf("the error does not contain %v", test.wantIs)
			}
		})
	}
	if _, err := n.Start(t.Context(), Program{Args: []string{"true"}, ExtraFiles: make([]*os.File, 251)}); err == nil ||
		err.Error() != "cannot pass 254 files to a program" {
		t.Errorf("got the error %v for too many files", err)
	}
	// The server still works.
	if got, _ := run(t, n, Program{Args: []string{"echo", "ok"}}); got != "ok\n" {
		t.Errorf("got %q", got)
	}
}

func TestLookPath(t *testing.T) {
	directory := t.TempDir()
	for name, mode := range map[string]fs.FileMode{"a/program": 0o755, "b/program": 0o755, "a/plain": 0o644, "b/plain": 0o755, "here": 0o755} {
		path := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, mode); err != nil {
			t.Fatal(err)
		}
	}
	a, b := filepath.Join(directory, "a"), filepath.Join(directory, "b")
	for _, test := range []struct {
		name string
		env  []string
		want string
	}{
		{"program", []string{"PATH=" + a + ":" + b}, a + "/program"},
		{"program", []string{"PATH=/nonexistent:" + b + ":" + a}, b + "/program"},
		{"program", []string{"PATH=" + a, "PATH=" + b}, b + "/program"},
		{"program", []string{"PATH=" + a + "/program:" + b}, b + "/program"},
		{"plain", []string{"PATH=" + a + ":" + b}, b + "/plain"},
		{"here", []string{"PATH="}, "here"},
		{"program", []string{"PATH=a"}, "a/program"},
		{"b/program", []string{"PATH=" + a}, "b/program"},
		{"./here", nil, "./here"},
		{"sh", nil, "/bin/sh"},
		{"sh", []string{"XPATH=/nonexistent"}, "/bin/sh"},
	} {
		if got, err := lookPath(test.name, test.env, directory); err != nil || got != test.want {
			t.Errorf("%s with %q: got (%q, %v), want %q", test.name, test.env, got, err, test.want)
		}
	}
}

func TestSignal(t *testing.T) { forEachServer(t, testSignal) }

func testSignal(t *testing.T, n *Namespace) {
	// The signal must reach the whole process group.
	process, output := startProgramWithOutput(t, n, Program{Args: []string{"sh", "-c",
		`trap 'wait; echo parent; exit 5' USR1; sh -c 'trap "echo child; exit" USR1; echo ready; while true; do sleep 0.01; done' 2>/dev/null & wait`}})
	if line := readLine(t, output); line != "ready" {
		t.Fatalf("got %q", line)
	}
	if err := process.Signal(syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(output)
	if err != nil || string(rest) != "child\nparent\n" {
		t.Errorf("got %q (%v)", rest, err)
	}
	if status, err := process.Wait(); err != nil || status.ExitStatus() != 5 {
		t.Errorf("got the status %x (%v), want the exit status 5", status, err)
	}
	if err := process.Signal(syscall.SIGTERM); err != nil {
		t.Errorf("a signal after the end has failed: %v", err)
	}
}

// TestClientEnd checks what happens to a program if its client disappears.
func TestClientEnd(t *testing.T) { forEachServer(t, testClientEnd) }

func testClientEnd(t *testing.T, n *Namespace) {
	for name, script := range map[string]string{
		"SIGTERM":       `echo $$; exec sleep 60`,
		"SIGKILL":       `trap '' TERM; echo $$; while true; do sleep 1; done`,
		"stopped":       `echo $$; kill -STOP $$; sleep 60`,
		"process group": `trap '' TERM; (trap - TERM; exec sleep 60) & echo $!; wait; exec sleep 60`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			process, output := startProgramWithOutput(t, n, Program{Args: []string{"sh", "-c", script}})
			pid := readPID(t, output)
			if err := process.Close(); err != nil {
				t.Error(err)
			}
			waitForEnd(t, pid)
			if process.PID != pid {
				waitForEnd(t, process.PID)
			}
			if _, err := process.Wait(); err == nil {
				t.Error("the status is known although the connection was closed")
			}
		})
	}
}

// TestBackgroundProcess checks that a process can survive the program that has started it, and that the server collects
// it although it is not its child.
func TestBackgroundProcess(t *testing.T) { forEachServer(t, testBackgroundProcess) }

func testBackgroundProcess(t *testing.T, n *Namespace) {
	process, output := startProgramWithOutput(t, n, Program{Args: []string{"sh", "-c", `sleep 60 >/dev/null & echo $!`}})
	child := readPID(t, output)
	if status, err := process.Wait(); err != nil || status != 0 {
		t.Errorf("got the status %x (%v)", status, err)
	}
	process.Close()
	time.Sleep(50 * time.Millisecond)
	if err := unix.Kill(child, 0); err != nil {
		t.Errorf("the background process has been ended: %v", err)
	}
	unix.Kill(child, unix.SIGKILL)
	waitForEnd(t, child) // A zombie would still exist.
}

func TestConcurrentPrograms(t *testing.T) { forEachServer(t, testConcurrentPrograms) }

func testConcurrentPrograms(t *testing.T, n *Namespace) {
	var group sync.WaitGroup
	for i := range 60 {
		group.Go(func() {
			// Some of them fail, which must not affect the others.
			if i%5 == 0 {
				if _, err := n.Start(t.Context(), Program{Args: []string{"/proc/version"}}); err == nil {
					t.Error("a file that is no program was started")
				}
				return
			}
			process, err := n.Start(t.Context(), Program{Args: []string{"sh", "-c", fmt.Sprintf("(true &); exit %d", i)}})
			if err != nil {
				t.Error(err)
				return
			}
			defer process.Close()
			if status, err := process.Wait(); err != nil || status.ExitStatus() != i {
				t.Errorf("got the status %x (%v), want %d", status, err, i)
			}
		})
	}
	group.Wait()
}

// TestDelayedStart checks that other programs can start and end while a lease on its file delays the start of a program.
func TestDelayedStart(t *testing.T) { forEachServer(t, testDelayedStart) }

func testDelayedStart(t *testing.T, n *Namespace) {
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 4\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	setLease := func(lease int) error {
		_, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, lease)
		return err
	}
	if err := setLease(unix.F_WRLCK); err == unix.EINVAL {
		t.Skip("the file system does not support leases")
	} else if err != nil {
		t.Fatal(err)
	}
	environment := append(os.Environ(), "LARGE="+strings.Repeat("x", 100<<10))
	exitStatus := func(args ...string) string {
		process, err := n.Start(t.Context(), Program{Args: args, Env: environment})
		if err != nil {
			return err.Error()
		}
		defer process.Close()
		status, err := process.Wait()
		return fmt.Sprint(status.ExitStatus(), err)
	}
	delayed := make(chan string, 1)
	go func() { delayed <- exitStatus(path) }()
	for lease := unix.F_WRLCK; lease == unix.F_WRLCK; time.Sleep(time.Millisecond) { // It changes when somebody waits for its end.
		if lease, err = unix.FcntlInt(file.Fd(), unix.F_GETLEASE, 0); err != nil {
			t.Fatal(err)
		}
	}
	for range 10 { // By default, Go would collect garbage because of the large environments.
		if got, want := exitStatus("sh", "-c", "exit 3"), "3 <nil>"; got != want {
			t.Fatalf("another program has the exit status %s, want %s", got, want)
		}
	}
	select {
	case got := <-delayed:
		t.Errorf("the lease has not delayed the program, which has the exit status %s", got)
		return
	default:
	}
	if err := setLease(unix.F_UNLCK); err != nil {
		t.Fatal(err)
	}
	if got, want := <-delayed, "4 <nil>"; got != want {
		t.Errorf("the program has the exit status %s, want %s", got, want)
	}
}

// TestManyDelayedStarts checks that the init process still notices the end of other programs if it cannot start several ones.
func TestManyDelayedStarts(t *testing.T) {
	n := startServer(t)
	input, end, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer end.Close()
	other, err := n.Start(t.Context(), Program{Args: []string{"sh", "-c", "read -r line; exit 3"}, Stdin: input})
	input.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	var files []*os.File
	release := func() {
		for _, file := range files {
			file.Close()
		}
	}
	defer release()
	results := make(chan string, minThreads+1)
	directory := t.TempDir()
	for i := range cap(results) {
		path := filepath.Join(directory, strconv.Itoa(i))
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 4\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
		if _, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err == unix.EINVAL {
			t.Skip("the file system does not support leases")
		} else if err != nil {
			t.Fatal(err)
		}
		go func() {
			process, err := n.Start(t.Context(), Program{Args: []string{path}})
			if err != nil {
				results <- err.Error()
				return
			}
			defer process.Close()
			status, err := process.Wait()
			results <- fmt.Sprint(status.ExitStatus(), err)
		}()
	}
	for delayed := 0; delayed < minThreads-1; time.Sleep(time.Millisecond) {
		delayed = 0
		for _, file := range files {
			if lease, err := unix.FcntlInt(file.Fd(), unix.F_GETLEASE, 0); err != nil {
				t.Fatal(err)
			} else if lease != unix.F_WRLCK { // Somebody waits for its end.
				delayed++
			}
		}
	}
	end.Close()
	ended := time.AfterFunc(10*time.Second, func() {
		t.Error("the init process does not notice the end of a program")
		release()
	})
	if status, err := other.Wait(); err != nil || status.ExitStatus() != 3 {
		t.Errorf("the other program has the status %x and the error %v", status, err)
	}
	if ended.Stop() {
		release()
	}
	for range files {
		if got, want := <-results, "4 <nil>"; got != want {
			t.Errorf("a program has the exit status %s, want %s", got, want)
		}
	}
}

// TestStartDuringEnd checks that no program starts after the init process has begun to end all of them, and that this also ends a
// program that is just starting.
func TestStartDuringEnd(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	s := &server{programs: make(map[int]*runningProgram), starts: make(chan struct{}, 1), ending: true}
	prepared := false
	program, err := s.fork("/bin/sleep", []string{"sleep", "0"}, &syscall.ProcAttr{}, func() error {
		prepared = true
		return nil
	})
	if !errors.Is(err, errInitEnded) || prepared {
		t.Errorf("got the program %v and the error %v, want %v", program, err, errInitEnded)
	}

	output, file, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	s.ending = false
	program, err = s.fork("/bin/sleep", []string{"sleep", "100"}, &syscall.ProcAttr{Files: []uintptr{null.Fd(), file.Fd()}}, func() error {
		s.ending = true
		return nil
	})
	file.Close()
	if !errors.Is(err, errInitEnded) {
		t.Errorf("got the program %v and the error %v, want %v", program, err, errInitEnded)
	}
	output.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := output.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the program has not ended: %v", err)
	}
	s.reports.Wait()
}

func TestTerminal(t *testing.T) { forEachServer(t, testTerminal) }

func testTerminal(t *testing.T, n *Namespace) {
	process, err := n.Start(t.Context(), Program{
		// Opening /dev/tty works only if the terminal is the controlling one.
		Args: []string{"sh", "-c", `stty size; echo tty >/dev/tty; read -r line; echo "got $line" >&2; read -r line; echo end`},
		Env:  os.Environ(), Terminal: &terminal.Size{Rows: 33, Columns: 77},
	})
	if err != nil && errors.Is(err, fs.ErrNotExist) {
		t.Skipf("this system does not allow terminals: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer process.Close()
	expect := func(want string) {
		t.Helper()
		if line := readLine(t, process.Terminal); line != want+"\r" {
			t.Fatalf("got %q, want %q", line, want+"\r")
		}
	}
	expect("33 77")
	expect("tty")
	process.Terminal.WriteString("input\r")
	expect("input")
	expect("got input")
	process.Terminal.WriteString("\x03") // Ctrl+C
	if status, err := process.Wait(); err != nil || !status.Signaled() || status.Signal() != syscall.SIGINT {
		t.Errorf("got the status %x (%v), want SIGINT", status, err)
	}
	// Nobody else has the terminal open.
	if rest, err := io.ReadAll(process.Terminal); !errors.Is(err, unix.EIO) {
		t.Errorf("got %q and the error %v, want %v", rest, err, unix.EIO)
	}
}

// TestTerminalHangup checks that a shell ends if the terminal of the user is closed.
func TestTerminalHangup(t *testing.T) { forEachServer(t, testTerminalHangup) }

func testTerminalHangup(t *testing.T, n *Namespace) {
	process, err := n.Start(t.Context(), Program{
		Args: []string{"sh", "-c", `trap '' TERM; echo $$; sleep 60`}, Env: os.Environ(), Terminal: &terminal.Size{},
	})
	if err != nil {
		t.Skipf("this system does not allow terminals: %v", err)
	}
	pid := readPIDFromTerminal(t, process.Terminal)
	start := time.Now()
	process.Close()
	waitForEnd(t, pid)
	if waited := time.Since(start); waited > programGrace {
		t.Errorf("the program has ended only after %v", waited)
	}
}

func readPIDFromTerminal(t *testing.T, file *os.File) int {
	t.Helper()
	pid, err := strconv.Atoi(strings.TrimSuffix(readLine(t, file), "\r"))
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

// TestInvalidClients checks that clients that do not follow the protocol do not disturb others.
func TestInvalidClients(t *testing.T) { forEachServer(t, testInvalidClients) }

func testInvalidClients(t *testing.T, n *Namespace) {
	connect := func() *ipc.Conn {
		conn, file, err := ipc.Pair()
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err := n.connect(file); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	connect().Close()
	silent := connect()
	defer silent.Close()
	incomplete := connect()
	defer incomplete.Close()
	if err := incomplete.Send(programRequest{Args: []ipc.Bytes{"true"}}); err != nil { // without files
		t.Fatal(err)
	}
	var response programResponse
	if _, err := incomplete.Receive(&response, 0); err != nil || response.Error == nil ||
		response.Error.Message != errMissingFiles.Error() {
		t.Errorf("got %+v (%v)", response, err)
	}
	signal := connect()
	defer signal.Close()
	program, output := startProgramWithOutput(t, n, Program{Args: []string{"sh", "-c", "echo; sleep 60"}})
	readLine(t, output)
	if err := program.Signal(1000); err != nil { // does not exist
		t.Error(err)
	}
	if got, _ := run(t, n, Program{Args: []string{"echo", "ok"}}); got != "ok\n" {
		t.Errorf("got %q", got)
	}
	select {
	case <-program.Done():
		t.Error("an invalid signal has ended the program")
	default:
	}
}

// TestInvalidServer checks that a client does not trust the init process.
func TestInvalidServer(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	program := Program{Args: []string{"true"}}
	for _, test := range []struct {
		name    string
		program Program
		answer  func(conn *ipc.Conn)
		want    string
	}{
		{"end", program, func(conn *ipc.Conn) { conn.Close() }, errInitEnded.Error()},
		{"unexpected terminal", program, func(conn *ipc.Conn) { conn.Send(programResponse{Started: 5}, null) },
			"the init process has sent an invalid answer"},
		{"missing terminal", Program{Args: []string{"true"}, Terminal: &terminal.Size{}},
			func(conn *ipc.Conn) { conn.Send(programResponse{Started: 5}) }, "the init process has sent an invalid answer"},
		{"too many files", program, func(conn *ipc.Conn) { conn.Send(programResponse{Started: 5}, null, null) },
			"cannot receive a message from another process of pallium: it has too many files"},
		{"no JSON", program, func(conn *ipc.Conn) { conn.Send("text") }, "cannot receive a message from another process of pallium: json: "},
	} {
		client, file, err := ipc.Pair()
		if err != nil {
			t.Fatal(err)
		}
		server, err := ipc.FromFile(file)
		if err != nil {
			t.Fatal(err)
		}
		test.answer(server)
		if process, err := startProgram(t.Context(), client, test.program); err == nil || !strings.HasPrefix(err.Error(), test.want) {
			t.Errorf("%s: got (%v, %v), want the error %q", test.name, process, err, test.want)
		}
		server.Close()
	}

	client, file, err := ipc.Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := startProgram(ctx, client, program); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got the error %v from a server that does not answer, want %v", err, context.DeadlineExceeded)
	}
}
