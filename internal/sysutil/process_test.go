package sysutil

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// startScript starts a shell script in the background and returns its output line by line.
func startScript(t *testing.T, script string) (*Process, *bufio.Reader) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { read.Close() })
	cmd := exec.Command("sh", "-c", script)
	cmd.Stdout, cmd.Stderr = write, os.Stderr
	process, err := Start(cmd)
	write.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { process.Stop(0) })
	return process, bufio.NewReader(read)
}

func readLine(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(line, "\n")
}

func readNumber(t *testing.T, r *bufio.Reader) int {
	t.Helper()
	var number int
	if _, err := fmt.Sscan(readLine(t, r), &number); err != nil {
		t.Fatal(err)
	}
	return number
}

// requireEnd fails the test if a process that is not a child of the test still runs after a short time.
func requireEnd(t *testing.T, pid int) {
	t.Helper()
	for range 100 {
		if unix.Kill(pid, 0) == unix.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	unix.Kill(pid, unix.SIGKILL)
	t.Errorf("process %d still runs", pid)
}

func TestStop(t *testing.T) {
	const grace = 300 * time.Millisecond
	for _, test := range []struct {
		name       string
		script     string
		grace      time.Duration
		wantSignal syscall.Signal
		wantStatus int
		wantWait   bool // whether the whole grace period is needed
	}{
		{name: "default", script: `echo; exec sleep 60`, grace: time.Minute, wantSignal: syscall.SIGTERM},
		{name: "handler", script: `trap 'exit 3' TERM; echo; sleep 60 & wait`, grace: time.Minute, wantStatus: 3},
		{name: "ignored", script: `trap '' TERM; echo; exec sleep 60`, grace: grace, wantSignal: syscall.SIGKILL, wantWait: true},
		{name: "stopped", script: `echo; kill -STOP $$; sleep 60`, grace: time.Minute, wantSignal: syscall.SIGTERM},
		{name: "no grace period", script: `trap 'exit 3' TERM; echo; sleep 60 & wait`, wantSignal: syscall.SIGKILL},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			process, output := startScript(t, test.script)
			readLine(t, output)
			start := time.Now()
			if err := process.Stop(test.grace); err != nil {
				t.Fatal(err)
			}
			if waited := time.Since(start) >= grace; waited != test.wantWait {
				t.Errorf("Stop took %v", time.Since(start))
			}
			status := process.cmd.ProcessState.Sys().(syscall.WaitStatus)
			if status.Signaled() != (test.wantSignal != 0) || status.Signaled() && status.Signal() != test.wantSignal ||
				status.Exited() && status.ExitStatus() != test.wantStatus {
				t.Errorf("got the status %v, want signal %d or exit status %d", process.cmd.ProcessState, test.wantSignal,
					test.wantStatus)
			}
			if err := process.Stop(time.Minute); err != nil {
				t.Errorf("the second call failed: %v", err)
			}
			if err := process.Signal(syscall.SIGTERM); err != nil {
				t.Errorf("a signal after the end failed: %v", err)
			}
		})
	}
}

func TestWithPID(t *testing.T) {
	process, output := startScript(t, `echo; exec sleep 60`)
	readLine(t, output)
	reason := errors.New("the reason")
	err := process.WithPID(func(pid int) error {
		unix.Kill(pid, unix.SIGKILL)
		time.Sleep(100 * time.Millisecond)
		if err := unix.Kill(pid, 0); err != nil {
			t.Error("another process can get the ID:", err)
		}
		return reason
	})
	if err != reason {
		t.Errorf("got the error %v", err)
	}
	process.Wait()
	if err := process.WithPID(func(int) error { return reason }); err != nil {
		t.Error("The function has been called after the end of the program.")
	}
}

// TestGroupEnd checks that no process of the group survives, however the program ends.
func TestGroupEnd(t *testing.T) {
	const background = `(trap '' TERM; exec sleep 60) & echo $!; `
	t.Run("exit", func(t *testing.T) {
		process, output := startScript(t, background+`exit 4`)
		child := readNumber(t, output)
		var exit *exec.ExitError
		if err := process.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 4 {
			t.Errorf("got the error %v, want the exit status 4", err)
		}
		requireEnd(t, child)
	})
	t.Run("stop", func(t *testing.T) {
		process, output := startScript(t, background+`wait`)
		child := readNumber(t, output)
		if err := process.Stop(time.Minute); err != nil {
			t.Error(err)
		}
		requireEnd(t, child)
	})
}

func TestStartGroup(t *testing.T) {
	process, _ := startScript(t, `exec sleep 60`)
	if group, err := unix.Getpgid(process.PID()); err != nil || group != process.PID() {
		t.Errorf("the process group is %d (%v), want %d", group, err, process.PID())
	}
	session := &exec.Cmd{Path: "/bin/sh", Args: []string{"sh", "-c", "exec sleep 60"}, SysProcAttr: &syscall.SysProcAttr{Setsid: true}}
	process, err := Start(session)
	if err != nil {
		t.Fatal(err)
	}
	defer process.Stop(0)
	if id, err := unix.Getsid(process.PID()); err != nil || id != process.PID() {
		t.Errorf("the session is %d (%v), want %d", id, err, process.PID())
	}
}

func TestStartError(t *testing.T) {
	if process, err := Start(exec.Command("/nonexistent")); !errors.Is(err, os.ErrNotExist) || process != nil {
		t.Errorf("got (%v, %v), want an error about the missing file", process, err)
	}
}

// TestStartOutput checks that Wait does not hang if a process outside of the group keeps the output open.
func TestStartOutput(t *testing.T) {
	var output bytes.Buffer
	cmd := exec.Command("sh", "-c", `trap 'exit 0' TERM; setsid sh -c 'echo $$; kill $PPID; exec sleep 60' & wait`)
	cmd.Stdout = &output
	cmd.WaitDelay = 100 * time.Millisecond
	process, err := Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Wait(); !errors.Is(err, exec.ErrWaitDelay) {
		t.Errorf("got the error %v, want %v", err, exec.ErrWaitDelay)
	}
	var child int
	if _, err := fmt.Sscan(output.String(), &child); err != nil {
		t.Fatal(err)
	}
	unix.Kill(child, unix.SIGKILL)
}

// TestStartFromEndingThread checks that the program survives the thread that called Start.
func TestStartFromEndingThread(t *testing.T) {
	started := make(chan *Process)
	go func() {
		runtime.LockOSThread() // The thread ends together with the goroutine.
		process, err := Start(exec.Command("sleep", "60"))
		if err != nil {
			t.Error(err)
		}
		started <- process
	}()
	process := <-started
	if process == nil {
		return
	}
	defer process.Stop(0)
	select {
	case <-process.Done():
		t.Errorf("the program has ended with its thread: %v", process.Wait())
	case <-time.After(200 * time.Millisecond):
	}
}

// TestStartAfter checks that the program inherits the changes of the thread, which must exist as long as the program.
func TestStartAfter(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	cmd := exec.Command("sh", "-c", "umask; echo ready; exec sleep 60")
	cmd.Stdout = write
	process, err := StartAfter(func() error {
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			return err
		}
		unix.Umask(0o123)
		return nil
	}, cmd)
	write.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer process.Stop(0)
	output := bufio.NewReader(read)
	if umask := readLine(t, output); umask != "0123" {
		t.Errorf("the program has the umask %s", umask)
	}
	if own := unix.Umask(0o022); own == 0o123 {
		t.Error("the change affects other threads")
	} else {
		unix.Umask(own)
	}
	readLine(t, output)
	select {
	case <-process.Done():
		t.Errorf("the program has ended with its thread: %v", process.Wait())
	case <-time.After(200 * time.Millisecond):
	}
	if err := process.Stop(time.Minute); err != nil {
		t.Error(err)
	}

	failure := errors.New("failure")
	if process, err := StartAfter(func() error { return failure }, exec.Command("sleep", "60")); err != failure || process != nil {
		t.Errorf("got (%v, %v), want the error of the function", process, err)
	}
}

// TestParentKilled checks that the kernel ends the program if its parent is killed.
func TestParentKilled(t *testing.T) {
	parent := exec.Command("/proc/self/exe", "-test.run=^TestParentKilled$")
	parent.Env = append(os.Environ(), "PALLIUM_TEST_PARENT=1")
	if os.Getenv("PALLIUM_TEST_PARENT") != "" {
		process, err := Start(exec.Command("sleep", "60"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println(process.PID())
		process.Wait()
		return
	}
	parent.Stderr = os.Stderr
	stdout, err := parent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	child := readNumber(t, bufio.NewReader(stdout))
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, stdout)
	parent.Wait()
	requireEnd(t, child)
}

func TestStatusError(t *testing.T) {
	for script, want := range map[string]string{"exit 0": "<nil>", "exit 3": "exit status 3", "kill -9 $$": "signal: killed"} {
		cmd := exec.Command("sh", "-c", script)
		original := cmd.Run()
		got := StatusError(cmd.ProcessState.Sys().(syscall.WaitStatus))
		if fmt.Sprint(got) != want || fmt.Sprint(original) != want {
			t.Errorf("%s: got the error %v, want %s like the standard library: %v", script, got, want, original)
		}
	}
}
