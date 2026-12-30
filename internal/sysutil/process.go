package sysutil

import (
	"fmt"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// outputDelay limits how long the output of an ended process is awaited if another process keeps it open.
	outputDelay = time.Second
	// killDelay is the time in which the kernel must be able to end a process.
	killDelay = 5 * time.Second
)

// Process is a program that runs in the background.
type Process struct {
	cmd  *exec.Cmd
	pid  int
	done chan struct{}
	err  error // valid when done is closed

	mu    sync.Mutex
	ended bool // The kernel can give the process ID to another process.
}

// Start starts a program in the background. The program gets a process group of its own, so that signals from the
// terminal do not reach it. When it ends, the rest of its group is killed.
//
// If the current process ends without stopping the program, the kernel kills the program. This does not include its own
// child processes, unless the program is the init process of a PID namespace.
func Start(cmd *exec.Cmd) (*Process, error) {
	return start(cmd, func(p *Process) error { return onLastingThread(p.cmd.Start) })
}

// StartAfter is like [Start], but it starts the program on a new thread after the given function. The function can change
// the thread in ways that cannot be undone. For example, the program inherits the network namespace.
func StartAfter(prepare func() error, cmd *exec.Cmd) (*Process, error) {
	return start(cmd, func(p *Process) error {
		started := make(chan error, 1)
		goOnNewThread(func() {
			err := prepare()
			if err == nil {
				err = p.cmd.Start()
			}
			started <- err
			if err == nil {
				<-p.done // The kernel would kill the program together with the thread.
			}
		})
		return <-started
	})
}

// start starts a program with the given function.
func start(cmd *exec.Cmd, start func(*Process) error) (*Process, error) {
	var attributes syscall.SysProcAttr
	if cmd.SysProcAttr != nil {
		attributes = *cmd.SysProcAttr
	}
	attributes.Pdeathsig = syscall.SIGKILL
	attributes.Setpgid = !attributes.Setsid // The leader of a session already has its own group.
	cmd.SysProcAttr = &attributes
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = outputDelay
	}
	p := &Process{cmd: cmd, done: make(chan struct{})}
	if err := start(p); err != nil {
		return nil, ExplainStartError(cmd, err)
	}
	p.pid = cmd.Process.Pid
	go p.wait()
	return p, nil
}

// lastingThread returns a channel for functions that run on a thread that lives as long as the program.
var lastingThread = sync.OnceValue(func() chan<- func() {
	calls := make(chan func())
	go func() {
		runtime.LockOSThread()
		for call := range calls {
			call()
		}
	}()
	return calls
})

// onLastingThread is necessary for Pdeathsig, which refers to the thread that starts the process.
func onLastingThread(f func() error) error {
	result := make(chan error, 1)
	lastingThread() <- func() { result <- f() }
	return <-result
}

func (p *Process) wait() {
	// Until cmd.Wait is called, the process remains as a zombie and keeps its ID. Without this, the signal for the rest
	// of the group could hit a new process.
	for unix.Waitid(unix.P_PID, p.pid, nil, unix.WEXITED|unix.WNOWAIT, nil) == unix.EINTR {
	}
	p.mu.Lock()
	unix.Kill(-p.pid, unix.SIGKILL) // This fails if the group has no other processes.
	p.ended = true
	p.mu.Unlock()
	p.err = p.cmd.Wait()
	close(p.done)
}

// PID returns the process ID. As soon as the program has ended, it can belong to another process; see [Process.WithPID].
func (p *Process) PID() int { return p.pid }

// Done returns a channel that is closed when the program has ended.
func (p *Process) Done() <-chan struct{} { return p.done }

// Wait waits until the program has ended and returns the same error as exec.Cmd.Wait.
func (p *Process) Wait() error {
	<-p.done
	return p.err
}

// WithPID calls a function with the process ID, which cannot belong to another process before the function returns. It does
// nothing if the program has already ended.
func (p *Process) WithPID(f func(pid int) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ended {
		return nil
	}
	return f(p.pid)
}

// Signal sends a signal to the process group. It does nothing if the program has already ended.
func (p *Process) Signal(signal syscall.Signal) error {
	return p.WithPID(func(pid int) error {
		if err := unix.Kill(-pid, signal); err != nil {
			return fmt.Errorf("cannot send the signal %q to %s: %w", signal, p, err)
		}
		return nil
	})
}

// Stop ends the program and waits until it has ended. The program gets SIGTERM, and SIGKILL if it still runs after the
// grace period. Stop returns nil if the program has already ended, whatever its exit status is.
func (p *Process) Stop(grace time.Duration) error {
	if grace > 0 {
		// A stopped process would not receive the first signal without the second one.
		for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGCONT} {
			if err := p.Signal(signal); err != nil {
				return err
			}
		}
		select {
		case <-p.done:
			return nil
		case <-time.After(grace):
		}
	}
	if err := p.Signal(syscall.SIGKILL); err != nil {
		return err
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(killDelay):
		return fmt.Errorf("%s does not end, although it has been killed", p)
	}
}

// String describes the program for error messages.
func (p *Process) String() string {
	return fmt.Sprintf("process %d (%s)", p.pid, p.cmd.Path)
}

// StatusError describes how a program has ended, in the same way as the error of exec.Cmd.Wait. It returns nil if the program was
// successful.
func StatusError(status syscall.WaitStatus) error {
	switch {
	case status.Signaled():
		return fmt.Errorf("signal: %v", status.Signal())
	case status.ExitStatus() != 0:
		return fmt.Errorf("exit status %d", status.ExitStatus())
	default:
		return nil
	}
}
