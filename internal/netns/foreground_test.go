package netns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/terminal"
)

func init() {
	// This role plays the front end. It runs a shell script and returns its status in the same way as a shell.
	reexec.Register("test-front-end", func(args []string) int {
		foregroundGrace = 200 * time.Millisecond
		status, err := RunInForeground(context.Background(), Program{Args: []string{"sh", "-c", args[0]}, Env: os.Environ()},
			startInTestServer)
		switch {
		case err != nil:
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 99
		case status.Signaled():
			return 128 + int(status.Signal())
		default:
			return status.ExitStatus()
		}
	})
}

func init() {
	// This role plays a shell that runs the front end as a background job. When the user enters a line, it brings the job
	// to the foreground without a signal.
	reexec.Register("test-background", func(args []string) int {
		cmd := reexec.Command("test-front-end", args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 99
		}
		if _, err := os.Stdin.Read(make([]byte, 100)); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
		} else if err := unix.IoctlSetPointerInt(0, unix.TIOCSPGRP, cmd.Process.Pid); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		return exitStatus(cmd.Wait())
	})
}

// startInTestServer starts a program in a server that ends together with the current process.
func startInTestServer(ctx context.Context, program Program) (*Process, error) {
	if reason, ok := strings.CutPrefix(program.Args[2], "never"); ok {
		fmt.Println("starting")
		<-ctx.Done()
		if reason != "" {
			return nil, errors.New(reason)
		}
		return nil, ctx.Err()
	}
	conn, file, err := ipc.Pair()
	if err != nil {
		return nil, err
	}
	cmd := reexec.Command("test-server")
	cmd.ExtraFiles = []*os.File{file}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	file.Close()
	return (&Namespace{control: conn}).Start(ctx, program)
}

func exitStatus(err error) int {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

func TestForegroundFiles(t *testing.T) {
	cmd := reexec.Command("test-front-end", `cat; echo error >&2; exit 7`)
	cmd.Stdin = strings.NewReader("input")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if status := exitStatus(cmd.Run()); status != 7 || stdout.String() != "input" || stderr.String() != "error\n" {
		t.Errorf("got the status %d, the output %q and the error output %q", status, &stdout, &stderr)
	}
}

// TestForegroundUmask checks that the program gets the umask of the front end, and not that of the process that starts it.
func TestForegroundUmask(t *testing.T) {
	server := startServer(t)
	defer unix.Umask(unix.Umask(0o135))
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer func(stdout *os.File) { os.Stdout = stdout }(os.Stdout)
	os.Stdout = write
	status, err := RunInForeground(t.Context(), Program{Args: []string{"sh", "-c", "umask"}, Env: os.Environ()}, server.Start)
	write.Close()
	output, readErr := io.ReadAll(read)
	if err := errors.Join(err, readErr); err != nil || status != 0 || string(output) != "0135\n" {
		t.Errorf("got the umask %q with the status %x (%v), want 0135", output, status, err)
	}
}

func TestForegroundSignals(t *testing.T) {
	// If the tests run in the background of a shell script, some signals are ignored. New processes would inherit this.
	signal.Notify(make(chan os.Signal, 1), forwardedSignals...)
	t.Cleanup(func() { signal.Reset(forwardedSignals...) }) // The parallel tests start after the end of this function.
	// The scripts print a line when they are ready. They wait before that, because a signal cancels the start until the
	// front end knows that the program is running.
	for _, test := range []struct {
		name    string
		script  string
		ignored string // signal that the front end ignores from the beginning
		signals []syscall.Signal
		want    int
	}{
		{name: "SIGINT", script: `sleep 0.1; echo; exec sleep 60`, signals: []syscall.Signal{syscall.SIGINT}, want: 130},
		{name: "SIGINT with handler", script: `trap 'exit 3' INT; sleep 0.1; echo; sleep 60 & wait`, signals: []syscall.Signal{syscall.SIGINT}, want: 3},
		{name: "SIGUSR1", script: `trap 'exit 4' USR1; sleep 0.1; echo; sleep 60 & wait`, signals: []syscall.Signal{syscall.SIGUSR1}, want: 4},
		{name: "SIGTERM ignored", script: `trap '' TERM; sleep 0.1; echo; sleep 60`, signals: []syscall.Signal{syscall.SIGTERM}, want: 137},
		{name: "SIGHUP ignored", script: `trap '' HUP; sleep 0.1; echo; sleep 60`, signals: []syscall.Signal{syscall.SIGHUP}, want: 137},
		{name: "nohup", script: `trap 'exit 5' HUP; trap 'exit 6' USR1; sleep 0.1; echo; while true; do sleep 0.01; done`, ignored: "HUP",
			signals: []syscall.Signal{syscall.SIGHUP, syscall.SIGUSR1}, want: 6},
		{name: "during the start", script: `never`, signals: []syscall.Signal{syscall.SIGTERM}, want: 143},
		{name: "during the start with an error", script: `never: test`, signals: []syscall.Signal{syscall.SIGINT}, want: 99},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cmd := reexec.Command("test-front-end", test.script)
			if test.ignored != "" {
				cmd = exec.Command("sh", "-c", `trap '' `+test.ignored+`; exec "$@"`, "sh", "/proc/"+fmt.Sprint(os.Getpid())+"/exe",
					"internal", "test-front-end", test.script)
			}
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			cmd.Stdout, cmd.Stderr = write, os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			write.Close()
			readLine(t, read)
			for _, signal := range test.signals {
				if err := cmd.Process.Signal(signal); err != nil {
					t.Fatal(err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if status := exitStatus(cmd.Wait()); status != test.want {
				t.Errorf("got the status %d, want %d", status, test.want)
			}
		})
	}
}

// startInTerminal starts a role with a new terminal and returns the controller, which represents the user.
func startInTerminal(t *testing.T, role, script string) (user, userTerminal *os.File, cmd *exec.Cmd) {
	t.Helper()
	user, userTerminal, err := terminal.Open(terminal.Size{Rows: 24, Columns: 80})
	if err != nil {
		t.Skipf("this system does not allow terminals: %v", err)
	}
	t.Cleanup(func() { user.Close(); userTerminal.Close() })
	user.SetReadDeadline(time.Now().Add(20 * time.Second))
	cmd = reexec.Command(role, script)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = userTerminal, userTerminal, userTerminal
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	return user, userTerminal, cmd
}

func expectLine(t *testing.T, user *os.File, want string) {
	t.Helper()
	if line := readLine(t, user); line != want+"\r" {
		t.Errorf("got %q, want %q", line, want+"\r")
	}
}

// The mode of a terminal tells who uses it. Bash disables the echo at its prompt, but not the signals.
const (
	promptMode  = unix.ISIG
	programMode = unix.ISIG | unix.ECHO
	relayMode   = 0
)

func expectMode(t *testing.T, user *os.File, want uint32) {
	t.Helper()
	var mode *unix.Termios
	for range 500 {
		var err error
		if mode, err = unix.IoctlGetTermios(int(user.Fd()), unix.TCGETS); err != nil {
			t.Fatal(err)
		}
		if mode.Lflag&(unix.ISIG|unix.ECHO) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the terminal does not get into the mode %#x: %+v", want, mode)
}

func TestForegroundTerminal(t *testing.T) {
	user, userTerminal, cmd := startInTerminal(t, "test-front-end",
		`stty size; trap 'stty size' WINCH; trap 'echo; echo interrupted' INT; echo ready; while ! read -r line; do :; done; echo "got $line"; exit 8`)
	before, err := unix.IoctlGetTermios(int(userTerminal.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	expectLine(t, user, "24 80")
	expectLine(t, user, "ready")
	if err := terminal.SetSize(user, terminal.Size{Rows: 50, Columns: 132}); err != nil {
		t.Fatal(err)
	}
	expectLine(t, user, "50 132")
	user.WriteString("\x03")
	expectLine(t, user, "^C")
	expectLine(t, user, "interrupted")
	user.WriteString("text\r")
	expectLine(t, user, "text")
	expectLine(t, user, "got text")
	if status := exitStatus(cmd.Wait()); status != 8 {
		t.Errorf("got the status %d, want 8", status)
	}
	after, err := unix.IoctlGetTermios(int(userTerminal.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	if before.Lflag&unix.ECHO == 0 || *after != *before {
		t.Errorf("the mode of the terminal was not restored: got %+v, want %+v", after, before)
	}
}

// TestForegroundHangup checks that the program ends when the user closes the window.
func TestForegroundHangup(t *testing.T) {
	user, userTerminal, cmd := startInTerminal(t, "test-front-end", `trap '' HUP; echo $$; while true; do sleep 1; done`)
	pid := readPIDFromTerminal(t, user)
	userTerminal.Close()
	user.Close()
	ended := make(chan struct{})
	go func() { cmd.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Error("the front end does not end")
	}
	waitForEnd(t, pid)
}

// TestForegroundLater checks that the program gets the input when the front end comes to the foreground.
func TestForegroundLater(t *testing.T) {
	user, _, cmd := startInTerminal(t, "test-background", `echo ready; read -r line; echo "got $line"; stty size; exit 9`)
	expectLine(t, user, "ready\r")
	if err := terminal.SetSize(user, terminal.Size{Rows: 50, Columns: 132}); err != nil {
		t.Fatal(err)
	}
	user.WriteString("for the shell\r")
	expectLine(t, user, "for the shell")
	expectMode(t, user, relayMode)
	user.WriteString("for the program\r")
	expectLine(t, user, "for the program")
	expectLine(t, user, "got for the program")
	expectLine(t, user, "50 132")
	if status := exitStatus(cmd.Wait()); status != 9 {
		t.Errorf("got the status %d, want 9", status)
	}
}

// interactiveShell is a shell with job control. The test plays the role of its user.
type interactiveShell struct {
	t      *testing.T
	user   *os.File // the controller of the terminal
	seen   string   // everything that the terminal has shown
	unread string   // the part of it in which the test has not found anything yet
}

func startShell(t *testing.T) *interactiveShell {
	t.Helper()
	user, userTerminal, err := terminal.Open(terminal.Size{Rows: 24, Columns: 80})
	if err != nil {
		t.Skipf("this system does not allow terminals: %v", err)
	}
	defer userTerminal.Close()
	t.Cleanup(func() { user.Close() })
	user.SetReadDeadline(time.Now().Add(20 * time.Second))
	shell := exec.Command("bash", "--norc", "--noprofile", "-i")
	shell.Stdin, shell.Stdout, shell.Stderr = userTerminal, userTerminal, userTerminal
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := shell.Start(); err != nil {
		t.Skipf("this system has no bash: %v", err)
	}
	t.Cleanup(func() {
		shell.Process.Kill()
		shell.Wait()
	})
	s := &interactiveShell{t: t, user: user}
	s.enter("PS1=")
	return s
}

func (s *interactiveShell) enter(line string) {
	s.t.Helper()
	if _, err := s.user.WriteString(line + "\r"); err != nil {
		s.t.Fatal(err)
	}
}

// expect waits until the terminal shows something and returns the first group of the regular expression, if there is one.
// What the test types appears as well, so the expression must not match that.
func (s *interactiveShell) expect(expression string) string {
	s.t.Helper()
	pattern := regexp.MustCompile(expression)
	buffer := make([]byte, 4096)
	for {
		if match := pattern.FindStringSubmatchIndex(s.unread); match != nil {
			group := s.unread[match[len(match)-2]:match[len(match)-1]]
			s.unread = s.unread[match[1]:]
			return group
		}
		n, err := s.user.Read(buffer)
		s.seen += string(buffer[:n])
		s.unread += string(buffer[:n])
		if err != nil {
			s.t.Fatalf("the terminal does not show %q (%v): %q", expression, err, s.seen)
		}
	}
}

// frontEndCommand is a shell command that starts the front end with a script. The script must not contain single quotes.
func frontEndCommand(script string) string {
	return fmt.Sprintf("/proc/%d/exe internal test-front-end '%s'", os.Getpid(), script)
}

// TestBackgroundJob starts the front end with "&" in a shell. Later, it brings the job to the foreground, stops it and
// continues it.
func TestBackgroundJob(t *testing.T) {
	shell := startShell(t)
	shell.enter(frontEndCommand(`echo started-$((1 + 1)); for i in 1 2; do read -r line; echo "got $line-$((1 + 1))"; stty size; done; exit 4`) + " &")
	shell.expect("started-2")
	time.Sleep(100 * time.Millisecond)
	// The shell gets the input, and the job is not stopped.
	shell.enter("echo shell-$((1 + 1)); jobs -l")
	shell.expect("shell-2")
	shell.expect("Running")
	expectMode(t, shell.user, promptMode) // Before that, bash reads the size and sets it again, which could undo the change.
	if err := terminal.SetSize(shell.user, terminal.Size{Rows: 50, Columns: 132}); err != nil {
		t.Fatal(err)
	}
	shell.enter("fg")
	shell.enter("first")
	shell.expect("got first-2")
	shell.expect("50 132")
	expectMode(t, shell.user, relayMode)

	job, err := unix.IoctlGetInt(int(shell.user.Fd()), unix.TIOCGPGRP)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Kill(-job, unix.SIGTSTP); err != nil {
		t.Fatal(err)
	}
	shell.expect("Stopped")
	expectMode(t, shell.user, promptMode)
	shell.enter("bg")
	time.Sleep(100 * time.Millisecond)
	shell.enter("echo again-$((1 + 1)); jobs -l")
	shell.expect("again-2")
	shell.expect("Running")
	expectMode(t, shell.user, promptMode)
	shell.enter("fg")
	expectMode(t, shell.user, relayMode)
	shell.enter("second")
	shell.expect("got second-2")
	expectMode(t, shell.user, promptMode) // The program would get what the user types before its end.
	shell.enter("echo status-$?")
	shell.expect("status-4")
	shell.enter("stty -a | grep -c ' echo '")
	shell.expect("1\r\n")
}

// TestPipeline checks that a program without a terminal of its own does not take the input away from the shell.
func TestPipeline(t *testing.T) {
	t.Run("background", func(t *testing.T) {
		shell := startShell(t)
		shell.enter(frontEndCommand(`cat; echo end-$((1 + 1))`) + " | cat &")
		shell.expect("end-2")
	})
	t.Run("stopped", func(t *testing.T) {
		shell := startShell(t)
		shell.enter(frontEndCommand(`echo "program $$"; read -r line; echo "got $line-$((1 + 1))"`) + " | cat")
		pid, err := strconv.Atoi(shell.expect(`program (\d+)`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := shell.user.WriteString("\x1a"); err != nil { // Ctrl+Z
			t.Fatal(err)
		}
		shell.expect("Stopped")
		waitForState(t, pid, 'T')
		expectMode(t, shell.user, promptMode)
		shell.enter("echo shell-$((1 + 1))")
		shell.expect("shell-2")
		expectMode(t, shell.user, promptMode)
		shell.enter("fg")
		shell.expect("internal test-front-end") // The shell shows which job it continues.
		expectMode(t, shell.user, programMode)
		shell.enter("text")
		shell.expect("got text-2")
	})
}

// waitForState waits until a process has a state, such as T for stopped ones.
func waitForState(t *testing.T, pid int, want byte) {
	t.Helper()
	var stat []byte
	for range 500 {
		var err error
		if stat, err = os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err != nil {
			t.Fatal(err)
		}
		// The state follows the name of the program, which is in parentheses and can contain any characters.
		if _, rest, ok := bytes.Cut(stat[bytes.LastIndexByte(stat, ')'):], []byte(" ")); ok && rest[0] == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("the process does not get into the state %c: %s", want, stat)
}

// TestSuspendWithoutShell checks that SIGTSTP does not stop the program forever if nobody could continue it.
func TestSuspendWithoutShell(t *testing.T) {
	run := func(delay time.Duration) (status int) {
		cmd := reexec.Command("test-front-end", `trap 'exit 6' USR1; echo; while true; do sleep 0.01; done`)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Stderr = os.Stderr
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
		defer timer.Stop()
		readLine(t, stdout.(*os.File))
		time.Sleep(delay)
		for _, signal := range []syscall.Signal{syscall.SIGTSTP, syscall.SIGUSR1} {
			if err := cmd.Process.Signal(signal); err != nil {
				t.Fatal(err)
			}
		}
		return exitStatus(cmd.Wait())
	}
	// The front end needs a moment to learn that the program is running. Until then, the second signal cancels the start.
	const cancelled = signalStatus + int(syscall.SIGUSR1)
	delay := 100 * time.Millisecond
	status := run(delay)
	for status == cancelled && delay < 5*time.Second {
		delay *= 2
		status = run(delay)
	}
	if status != 6 {
		t.Errorf("got the status %d, want 6", status)
	}
}

// TestForegroundPartialTerminal checks that the output is not changed if it does not go to a terminal.
func TestForegroundPartialTerminal(t *testing.T) {
	_, userTerminal, err := terminal.Open(terminal.Size{})
	if err != nil {
		t.Skipf("this system does not allow terminals: %v", err)
	}
	defer userTerminal.Close()
	cmd := reexec.Command("test-front-end", `[ -t 0 ] && [ ! -t 1 ] && printf 'a\nb'; (: </dev/tty) 2>/dev/null && echo controlling`)
	cmd.Stdin, cmd.Stderr = userTerminal, userTerminal
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if output, err := io.ReadAll(stdout); err != nil || string(output) != "a\nb" {
		t.Errorf("got the output %q (%v)", output, err)
	}
	cmd.Wait()
}
