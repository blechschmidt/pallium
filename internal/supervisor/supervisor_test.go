package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/security"
)

func TestMain(m *testing.M) {
	reexec.Init()
	os.Exit(m.Run())
}

const (
	testRole         = "test-supervisor"
	testCleanupError = "the session has not been removed completely: incomplete cleanup"
)

// testConfig describes a session that creates a file and removes it in the cleanup.
type testConfig struct {
	Path string
	// Failure is what the session does after it has created the file: "error", "panic", "exit", "slow", "question", "early",
	// "hang" or nothing.
	Failure      string
	CleanupError bool
	// Questions are asked at the same time during the setup.
	Questions []Question
	// InputSize is the number of bytes that the setup reads from the standard input of the front end.
	InputSize int
}

type testInformation struct {
	PID int
	// Answers contains the answers to the questions in their order. Errors have the prefix "error: ".
	Answers []string `json:",omitempty"`
	// Input is what the setup has read. HasInput says whether there is an input at all.
	Input    string `json:",omitempty"`
	HasInput bool   `json:",omitempty"`
}

func init() {
	Register(testRole, func(ctx context.Context, config testConfig, session *Session) error {
		if err := os.WriteFile(config.Path, nil, 0o600); err != nil {
			return err
		}
		session.Add(func() error {
			err := os.Remove(config.Path)
			if config.CleanupError {
				err = errors.Join(err, errors.New("incomplete cleanup"))
			}
			return err
		})
		switch config.Failure {
		case "error":
			return fmt.Errorf("broken setup: %w", unix.ENODEV)
		case "panic":
			panic("bug")
		case "exit":
			os.Exit(9)
		case "slow":
			<-ctx.Done()
			return errors.New("interrupted setup")
		case "question": // Nobody needs the first answer any more before the user has given it.
			short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			defer cancel()
			first := askSession(short, session, Question{Text: "First?"})
			return errors.New(first + ", " + askSession(ctx, session, Question{Text: "Second?"}))
		}
		information := testInformation{
			PID: os.Getpid(), Answers: make([]string, len(config.Questions)), HasInput: session.Input != nil,
		}
		if config.InputSize > 0 {
			input := make([]byte, config.InputSize)
			if _, err := io.ReadFull(session.Input, input); err != nil {
				return err
			}
			information.Input = string(input)
		}
		var questions sync.WaitGroup
		for i, question := range config.Questions {
			questions.Go(func() { information.Answers[i] = askSession(ctx, session, question) })
		}
		questions.Wait()
		if err := session.Ready(information); err != nil {
			return err
		}
		if len(config.Questions) > 0 {
			return errors.New(askSession(ctx, session, Question{Text: "Too late?"}))
		}
		if session.Input != nil {
			if _, err := session.Input.Stat(); !errors.Is(err, os.ErrClosed) {
				return fmt.Errorf("the input is still open after the setup: %v", err)
			}
		}
		switch config.Failure {
		case "early":
			return errors.New("lost connection")
		case "hang":
			session.Add(func() error { select {} })
		}
		<-ctx.Done()
		return nil
	})
	// This role plays the front end, so that the test can kill it.
	reexec.Register("test-front-end", func(args []string) int {
		s, err := start(testRole, testConfig{Path: args[0], CleanupError: true}, new(syscall.SysProcAttr), Dialog{})
		if err != nil {
			fmt.Println(err)
			return 1
		}
		fmt.Printf("%s\n", <-s.ready)
		<-s.done
		return 0
	})
}

func askSession(ctx context.Context, session *Session, question Question) string {
	answer, err := session.Ask(ctx, question)
	if err != nil {
		return "error: " + err.Error()
	}
	return answer
}

// startSession starts a session without a user namespace, which not all systems allow.
func startSession(t *testing.T, config testConfig) *Supervisor {
	t.Helper()
	return startAsking(t, config, nil)
}

// startAsking does the same with a function that answers questions.
func startAsking(t *testing.T, config testConfig, ask Asker) *Supervisor {
	t.Helper()
	return startWithDialog(t, config, Dialog{Ask: ask})
}

func startWithDialog(t *testing.T, config testConfig, dialog Dialog) *Supervisor {
	t.Helper()
	s, err := start(testRole, config, new(syscall.SysProcAttr), dialog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.cmd.Process.Kill(); <-s.done })
	return s
}

func waitReady(t *testing.T, s *Supervisor) {
	t.Helper()
	select {
	case <-s.ready:
	case <-s.done:
		t.Fatalf("the session has ended: %v", s.err)
	}
}

func checkRemoved(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the supervisor has not cleaned up: %v", err)
	}
}

func TestStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	s := startSession(t, testConfig{Path: path})
	waitReady(t, s)
	if session, err := unix.Getsid(s.cmd.Process.Pid); err != nil || session != s.cmd.Process.Pid {
		t.Errorf("the supervisor is in the session %d (%v), so it receives signals from the terminal", session, err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Error(err)
	}
	for range 2 {
		if err := s.Stop(time.Minute); err != nil {
			t.Error(err)
		}
	}
	if err := s.Err(); err != nil {
		t.Error(err)
	}
	checkRemoved(t, path)
}

func TestSignals(t *testing.T) {
	for _, signal := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		path := filepath.Join(t.TempDir(), "file")
		s := startSession(t, testConfig{Path: path})
		waitReady(t, s)
		if err := s.cmd.Process.Signal(signal); err != nil {
			t.Fatal(err)
		}
		<-s.Done()
		if err := s.Err(); err != nil {
			t.Errorf("%v: %v", signal, err)
		}
		checkRemoved(t, path)
	}
}

func TestErrors(t *testing.T) {
	for _, test := range []struct {
		name   string
		config testConfig
		signal syscall.Signal
		want   string // beginning of the error
		wantIs error
		remain bool // whether the file remains
	}{
		{name: "setup", config: testConfig{Failure: "error"}, want: "broken setup: no such device", wantIs: unix.ENODEV},
		{name: "panic", config: testConfig{Failure: "panic"}, want: "panic: bug\n"},
		{name: "after setup", config: testConfig{Failure: "early"}, want: "lost connection"},
		{name: "cleanup", config: testConfig{Failure: "early", CleanupError: true}, want: "lost connection\n" + testCleanupError},
		{name: "exit", config: testConfig{Failure: "exit"}, wantIs: errEnded, remain: true,
			want: "the supervisor has ended unexpectedly: exit status 9"},
		{name: "killed", signal: syscall.SIGKILL, wantIs: errEnded, remain: true,
			want: "the supervisor has ended unexpectedly: signal: killed"},
		{name: "invalid configuration", config: testConfig{Path: "/nonexistent/file"}, wantIs: fs.ErrNotExist,
			want: "open /nonexistent/file: no such file or directory"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.config.Path == "" {
				test.config.Path = filepath.Join(t.TempDir(), "file")
			}
			s := startSession(t, test.config)
			if test.signal != 0 {
				waitReady(t, s)
				s.cmd.Process.Signal(test.signal)
			}
			<-s.Done()
			if err := s.Err(); err == nil || !strings.HasPrefix(err.Error(), test.want) || test.wantIs != nil && !errors.Is(err, test.wantIs) {
				t.Errorf("got the error %q, want %q", err, test.want)
			}
			if !test.remain {
				checkRemoved(t, test.config.Path)
			}
		})
	}
}

func TestStopDuringSetup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	s := startSession(t, testConfig{Path: path, Failure: "slow"})
	for i := 0; ; i++ {
		if _, err := os.Lstat(path); err == nil {
			break
		} else if i > 500 {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := s.Stop(time.Minute); err == nil || err.Error() != "interrupted setup" {
		t.Errorf("got the error %v", err)
	}
	checkRemoved(t, path)
}

// TestWaitUntilReady checks the errors of a setup that does not succeed.
func TestWaitUntilReady(t *testing.T) {
	for _, test := range []struct {
		config testConfig
		want   string
	}{
		{config: testConfig{Failure: "slow"}, want: "context deadline exceeded"},
		{config: testConfig{Failure: "slow", CleanupError: true}, want: testCleanupError},
		{config: testConfig{Failure: "error"}, want: "broken setup: no such device"},
		{config: testConfig{Failure: "exit"}, want: "the supervisor has ended unexpectedly: exit status 9"},
	} {
		test.config.Path = filepath.Join(t.TempDir(), "file")
		s := startSession(t, test.config)
		timeout := time.Minute
		if test.config.Failure == "slow" {
			timeout = 100 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		if err := s.waitUntilReady(ctx, new(testInformation)); err == nil || err.Error() != test.want {
			t.Errorf("%+v: got the error %v, want %q", test.config, err, test.want)
		}
		select {
		case <-s.Done():
		default:
			t.Errorf("%+v: the supervisor still runs", test.config)
		}
		if test.config.Failure != "exit" {
			checkRemoved(t, test.config.Path)
		}
	}
}

func TestStopTimeout(t *testing.T) {
	s := startSession(t, testConfig{Path: filepath.Join(t.TempDir(), "file"), Failure: "hang"})
	waitReady(t, s)
	err := s.Stop(100 * time.Millisecond)
	if !errors.Is(err, errEnded) || !strings.Contains(err.Error(), "has been killed") {
		t.Errorf("got the error %v", err)
	}
}

// TestFrontEndKilled checks that the supervisor cleans up even if the front end cannot tell it to, and that the user
// learns about errors.
func TestFrontEndKilled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	frontEnd := reexec.Command("test-front-end", path)
	stderr, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	frontEnd.Stderr = stderr
	stdout, err := frontEnd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := frontEnd.Start(); err != nil {
		t.Fatal(err)
	}
	var pid int
	if _, err := fmt.Fscanf(stdout, `{"PID":%d}`, &pid); err != nil {
		t.Fatal(err)
	}
	if err := frontEnd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	frontEnd.Wait()
	for i := 0; unix.Kill(pid, 0) == nil; i++ {
		if i > 500 {
			unix.Kill(pid, unix.SIGKILL)
			t.Fatal("the supervisor does not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
	checkRemoved(t, path)
	if output, err := os.ReadFile(stderr.Name()); err != nil || string(output) != "Error: "+testCleanupError+"\n" {
		t.Errorf("got the error output %q (%v)", output, err)
	}
}

// TestInput checks that the setup can read the standard input of the front end, but only what it needs.
func TestInput(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	if _, err := write.WriteString("for the setup\nfor the program\n"); err != nil {
		t.Fatal(err)
	}
	write.Close()
	for _, test := range []struct {
		input *os.File
		size  int
		want  testInformation
	}{
		{read, 14, testInformation{Input: "for the setup\n", HasInput: true}},
		{nil, 0, testInformation{}},
	} {
		s := startWithDialog(t, testConfig{Path: filepath.Join(t.TempDir(), "file"), InputSize: test.size}, Dialog{Input: test.input})
		var got testInformation
		if err := s.waitUntilReady(t.Context(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Input != test.want.Input || got.HasInput != test.want.HasInput {
			t.Errorf("got %+v, want %+v", got, test.want)
		}
		if err := s.Stop(time.Minute); err != nil {
			t.Error(err)
		}
	}
	if rest, err := io.ReadAll(read); err != nil || string(rest) != "for the program\n" {
		t.Errorf("got the rest %q and the error %v", rest, err)
	}
}

// TestStart checks the real start, which needs a user namespace. If the system does not allow it, the error must say so.
func TestStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	var information testInformation
	s, err := Start(t.Context(), testRole, testConfig{Path: path}, &information, Dialog{})
	var pathError *fs.PathError
	if errors.As(err, &pathError) && !security.IsRoot() && errors.Is(err, fs.ErrPermission) {
		if want := "cannot start the supervisor of the session: "; !strings.HasPrefix(err.Error(), want) {
			t.Errorf("got the error %q, want %q", err, want)
		}
		t.Skipf("this system does not allow user namespaces: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if information.PID != s.cmd.Process.Pid {
		t.Errorf("got the information %+v, want the process ID %d", information, s.cmd.Process.Pid)
	}
	if err := s.Stop(time.Minute); err != nil {
		t.Error(err)
	}
	checkRemoved(t, path)

	_, err = Start(t.Context(), testRole, testConfig{Path: path, Failure: "error"}, &information, Dialog{})
	if !errors.Is(err, unix.ENODEV) || err.Error() != "broken setup: no such device" {
		t.Errorf("got the error %v for a failed setup", err)
	}
	checkRemoved(t, path)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := Start(ctx, testRole, testConfig{Path: path, Failure: "slow"}, &information, Dialog{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got the error %v after a timeout", err)
	}
	checkRemoved(t, path)
}
