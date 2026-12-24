package services

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// startScript starts a shell script that writes to a log, like a daemon of the lab. It does not need a machine.
func startScript(t *testing.T, script string) *daemon {
	t.Helper()
	log, err := os.Create(filepath.Join(t.TempDir(), "script.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command("sh", "-c", script)
	cmd.Stdout, cmd.Stderr = log, log
	process, err := sysutil.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{name: "script", process: process, logPath: log.Name()}
	t.Cleanup(func() { d.stop() })
	return d
}

func TestWaitUntilRepeatsTheAttempt(t *testing.T) {
	t.Parallel()
	d := startScript(t, "sleep 60")
	attempts := 0
	err := d.waitUntil(t.Context(), func(context.Context) error {
		if attempts++; attempts < 3 {
			return errors.New("not yet")
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Errorf("got the error %v after %d attempts", err, attempts)
	}
}

func TestWaitForLog(t *testing.T) {
	t.Parallel()
	d := startScript(t, "echo starting; sleep 0.2; echo ready; sleep 60")
	if err := d.waitForLog(t.Context(), "ready"); err != nil {
		t.Error(err)
	}
	// The last message of a program counts even if the program ends immediately afterwards.
	d = startScript(t, "echo done")
	<-d.process.Done()
	if err := d.waitForLog(t.Context(), "done"); err != nil {
		t.Error(err)
	}
}

// If a daemon ends, the reason must be known immediately and not only after the time limit.
func TestWaitUntilNoticesTheEndOfTheDaemon(t *testing.T) {
	t.Parallel()
	d := startScript(t, "seq 100; echo cannot open the configuration >&2; exit 3")
	begin := time.Now()
	err := d.waitUntil(t.Context(), func(context.Context) error { return errors.New("connection refused") })
	if elapsed := time.Since(begin); elapsed > testTimeout {
		t.Errorf("this took %v", elapsed)
	}
	if err == nil {
		t.Fatal("the daemon is ready even though it has ended")
	}
	for _, part := range []string{
		"script has ended (exit status 3)", "connection refused", "\n100\ncannot open the configuration",
	} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("the error does not contain %q: %v", part, err)
		}
	}
	if strings.Contains(err.Error(), "\n80\n") {
		t.Errorf("the error contains too much of the log: %v", err)
	}
}

func TestWaitUntilStopsWithTheContext(t *testing.T) {
	t.Parallel()
	d := startScript(t, "echo still starting; sleep 60")
	reason := errors.New("another service has failed")
	ctx, cancel := context.WithCancelCause(t.Context())
	attempts := 0
	err := d.waitUntil(ctx, func(context.Context) error {
		if attempts++; attempts == 1 {
			return errors.New("connection refused")
		}
		cancel(reason)
		return errors.New("signal: killed")
	})
	if !errors.Is(err, reason) {
		t.Fatalf("got the error %v", err)
	}
	// The error of an interrupted attempt would hide the real problem.
	if strings.Contains(err.Error(), "killed") {
		t.Errorf("the error describes the interrupted attempt: %v", err)
	}
	for _, part := range []string{"script is not ready", "connection refused"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("the error does not contain %q: %v", part, err)
		}
	}
}

// runInit runs a script like a daemon, but without a PID namespace, which requires privileges. It calls the function
// when the script has written its first line.
func runInit(t *testing.T, script string, started func(process *os.Process)) int {
	t.Helper()
	cmd := exec.Command("sh", "-c", initScript, "sh", "sh", "-c", script)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(testTimeout, func() {
		t.Errorf("%s: the script does not end", script)
		cmd.Process.Kill()
	})
	defer timer.Stop()
	if _, err := stdout.Read(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	started(cmd.Process)
	cmd.Wait()
	return cmd.ProcessState.ExitCode()
}

func TestInitScriptReturnsTheStatus(t *testing.T) {
	t.Parallel()
	for script, want := range map[string]int{"echo; exit 0": 0, "echo; exit 7": 7, "echo; kill -KILL $$": 137} {
		if got := runInit(t, script, func(*os.Process) {}); got != want {
			t.Errorf("%s: got the exit status %d, want %d", script, got, want)
		}
	}
}

func TestInitScriptPassesOnSIGTERM(t *testing.T) {
	t.Parallel()
	for script, want := range map[string]int{
		"echo; exec sleep 60": 143,
		// The program needs time for its cleanup and decides about its exit status.
		"trap 'sleep 0.3; exit 3' TERM; echo; while :; do sleep 0.1; done": 3,
	} {
		got := runInit(t, script, func(process *os.Process) { process.Signal(syscall.SIGTERM) })
		if got != want {
			t.Errorf("%s: got the exit status %d, want %d", script, got, want)
		}
	}
}
