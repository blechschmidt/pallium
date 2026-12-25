package netns

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/terminal"
)

// suspendDelay is the time in which a signal stops the current process, and in which a program starts after the request.
const suspendDelay = 100 * time.Millisecond

// foregroundGrace is the time that a program has to end after SIGTERM or SIGHUP. Tests use a shorter one.
var foregroundGrace = 5 * time.Second

// forwardedSignals have an effect on the program. The kernel sends some of them only to processes in the terminal of the
// user, to which the program does not belong.
var forwardedSignals = []os.Signal{
	syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGTSTP,
}

// RunInForeground runs a program as if the user had started it directly. The program uses the standard input, output and
// error and the umask of the current process, which passes on signals and waits for the end. If the user stops the
// current process, the program is stopped, too. The function starts the program, for example with Join.
//
// If all standard files are terminals, the program gets a new terminal. Its fields for these settings are ignored.
//
// A signal during the start cancels it. If the start then fails with the error of its context, the result is the same as
// if the signal had ended the program. If the context is cancelled, the program is ended.
func RunInForeground(
	ctx context.Context, program Program, start func(context.Context, Program) (*Process, error),
) (_ syscall.WaitStatus, err error) {
	signals := make(chan os.Signal, 10)
	// Signals that are ignored since the start of the process, for example because of nohup, must remain ignored.
	if wanted := slices.DeleteFunc(slices.Clone(forwardedSignals), signal.Ignored); len(wanted) > 0 {
		signal.Notify(signals, wanted...)
	}
	defer signal.Stop(signals)

	umask, err := sysutil.Umask()
	if err != nil {
		return 0, err
	}
	program.Umask = &umask
	program.Stdin, program.Stdout, program.Stderr, program.Terminal = os.Stdin, os.Stdout, os.Stderr, nil
	switch {
	case !terminal.IsTerminal(os.Stdin):
	case terminal.IsTerminal(os.Stdout) && terminal.IsTerminal(os.Stderr):
		size, err := terminal.GetSize(os.Stdin)
		if err != nil {
			return 0, err
		}
		program.Terminal = &size
	case !terminal.InForeground(os.Stdin):
		// The input is for the shell of the user. The kernel would not keep the program from reading it, because the program
		// does not belong to the same session.
		program.Stdin = nil
	}
	process, interrupted, err := startInterruptibly(ctx, signals, program, start)
	if process != nil {
		defer process.Close()
	}
	if err != nil || interrupted != 0 {
		return syscall.WaitStatus(interrupted), err // A wait status is the signal, if that has ended the program.
	}
	if program.Terminal != nil {
		relay, attachErr := terminal.Attach(os.Stdin, os.Stdout, process.Terminal)
		if attachErr != nil {
			return 0, attachErr
		}
		defer func() { err = errors.Join(err, relay.End()) }()
	}
	if err := waitInterruptibly(ctx, signals, process); err != nil {
		return 0, err
	}
	return process.Wait()
}

// signalStatus is added to the number of the signal that has ended a program.
const signalStatus = 128

// ExitStatus returns the exit status of a process that represents a program with the given status, as in a shell.
func ExitStatus(status syscall.WaitStatus) int {
	if status.Signaled() {
		return signalStatus + int(status.Signal())
	}
	return status.ExitStatus()
}

// startInterruptibly returns the signal if one has cancelled the start. If it returns a process, that has to be closed,
// even after a signal or an error.
func startInterruptibly(
	ctx context.Context, signals <-chan os.Signal, program Program, start func(context.Context, Program) (*Process, error),
) (_ *Process, interrupted syscall.Signal, _ error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		process *Process
		err     error
	}
	results := make(chan result, 1)
	go func() {
		process, err := start(ctx, program)
		results <- result{process, err}
	}()
	var suspension <-chan time.Time
	for {
		select {
		case r := <-results:
			switch {
			case interrupted != 0 && (r.err == nil || errors.Is(r.err, context.Canceled)):
				return r.process, interrupted, nil
			case r.err != nil: // After an interruption, this can be an error of the cleanup.
				return nil, 0, r.err
			case suspension != nil:
				return r.process, 0, suspend(r.process)
			default:
				return r.process, 0, nil
			}
		case received := <-signals:
			if received == syscall.SIGTSTP {
				suspension = time.After(suspendDelay) // The program may already have started without a report so far.
				continue
			}
			interrupted = received.(syscall.Signal)
			cancel()
		case <-suspension:
			suspension = nil
			if err := suspendSelf(); err != nil {
				return nil, 0, err
			}
		}
	}
}

// waitInterruptibly passes signals on until the program has ended.
func waitInterruptibly(ctx context.Context, signals <-chan os.Signal, process *Process) error {
	cancelled := ctx.Done()
	var timeout <-chan time.Time
	killed := false
	for {
		var received syscall.Signal
		select {
		case <-process.Done():
			return nil
		case s := <-signals:
			received = s.(syscall.Signal)
		case <-cancelled:
			received, cancelled = syscall.SIGTERM, nil
		case <-timeout:
			if killed {
				return errors.New("the program does not end, although it has been killed")
			}
			received, killed, timeout = syscall.SIGKILL, true, time.After(foregroundGrace)
		}
		if received == syscall.SIGTSTP {
			if err := suspend(process); err != nil {
				return err
			}
			continue
		}
		if err := process.Signal(received); err != nil {
			return err
		}
		if timeout == nil && (received == syscall.SIGTERM || received == syscall.SIGHUP) {
			timeout = time.After(foregroundGrace)
		}
	}
}

// suspend stops the program and the current process, for example because the user has pressed Ctrl+Z. When the user has
// continued the current process, it continues the program.
func suspend(process *Process) error {
	if err := process.Signal(syscall.SIGSTOP); err != nil {
		return err
	}
	if err := suspendSelf(); err != nil {
		return err
	}
	return process.Signal(syscall.SIGCONT)
}

// suspendSelf stops the current process. It returns when the user has continued it, for example with the command fg of
// the shell.
func suspendSelf() error {
	// Go cannot restore the effect of SIGTSTP after signal.Notify. SIGTTOU has the same one: it stops the process, unless
	// there is no shell that could continue it.
	err := unix.Kill(unix.Getpid(), unix.SIGTTOU)
	time.Sleep(suspendDelay)
	return err
}
