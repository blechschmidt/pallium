package reboottimer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

// Exit statuses of Run that do not come from the command.
const (
	// ExitRebooting means that the timer is still armed, so the system is about to restart.
	ExitRebooting = 124
	// ExitRefused means that the command was not started.
	ExitRefused = 125
)

// MinAfter is the shortest accepted time until the restart. It leaves enough time to confirm that the timer is armed.
const MinAfter = 10 * time.Second

// Options configure Run.
type Options struct {
	// After is the time until the timer restarts the system.
	After time.Duration
	// Checks are the connections that must work before the timer is armed and before it is cancelled.
	Checks []Check
	// CheckTimeout is how long the checks may fail, both before and after the command.
	CheckTimeout time.Duration
	// Logf reports what happens.
	Logf func(format string, args ...any)

	// timer is replaced in unit tests.
	timer timer
}

// Run arms the reboot timer, runs the command and cancels the timer if all checks succeed afterwards. In every other
// case, the timer stays armed and restarts the system: if the command hangs, if a connection is lost and if the calling
// process is killed.
//
// It returns the exit status of the command, or one of the statuses above. The command is not started if the timer
// cannot be armed.
func Run(ctx context.Context, opts Options, command []string) int {
	if opts.timer == nil {
		opts.timer = systemd{}
	}
	cmd, err := opts.prepare(ctx, command)
	if err != nil {
		opts.Logf("Refusing to run the test: %v", err)
		return ExitRefused
	}

	// While the timer is armed, a signal must not end this process, because it still has to check the connection.
	// SIGPIPE is received if the terminal is closed. The command does not inherit the handlers.
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	defer signal.Stop(signals)

	if err := opts.arm(ctx); err != nil {
		opts.Logf("Refusing to run the test: %v", err)
		return ExitRefused
	}
	opts.Logf("The reboot timer is armed. The system restarts in %v unless the test succeeds in time.", opts.After)

	status := runCommand(cmd, signals, opts.Logf)

	opts.Logf("The test ended with status %d. Checking the connection.", status)
	if err := waitForChecks(ctx, opts.Checks, opts.CheckTimeout); err != nil {
		opts.Logf("The connection is lost: %v", err)
		opts.reportTimer(ctx)
		return ExitRebooting
	}
	if err := opts.cancel(ctx); err != nil {
		opts.Logf("The connection works, but the reboot timer could not be cancelled: %v", err)
		opts.reportTimer(ctx)
		return ExitRebooting
	}
	opts.Logf("The connection works. The reboot timer is cancelled.")
	return status
}

// prepare checks all requirements that do not need the timer.
func (opts Options) prepare(ctx context.Context, command []string) (*exec.Cmd, error) {
	if len(command) == 0 {
		return nil, errors.New("no command")
	}
	if opts.After < MinAfter {
		return nil, fmt.Errorf("the reboot timer must run for at least %v", MinAfter)
	}
	if len(opts.Checks) == 0 {
		return nil, errors.New("without a check, nobody would notice that the connection is lost")
	}
	cmd := exec.Command(command[0], command[1:]...)
	if cmd.Err != nil {
		return nil, cmd.Err
	}
	// If a check fails already now, it would also fail after the test, and restarting the system would not help.
	if err := waitForChecks(ctx, opts.Checks, opts.CheckTimeout); err != nil {
		return nil, fmt.Errorf("the connection does not work: %w", err)
	}
	return cmd, nil
}

// arm arms the timer and confirms that it will fire in time.
func (opts Options) arm(ctx context.Context) error {
	if err := opts.timer.arm(ctx, opts.After); err != nil {
		if remaining, remainingErr := opts.timer.remaining(ctx); remainingErr == nil {
			return fmt.Errorf("another reboot timer is armed, which restarts the system in %v: %w",
				remaining.Round(time.Second), err)
		}
		return fmt.Errorf("the reboot timer could not be armed: %w", err)
	}
	remaining, err := opts.timer.remaining(ctx)
	if err == nil && remaining > opts.After+accuracy {
		err = fmt.Errorf("it expires in %v instead of %v", remaining, opts.After)
	}
	if err == nil {
		return nil
	}
	err = fmt.Errorf("the reboot timer could not be confirmed: %w", err)
	if cancelErr := opts.timer.cancel(ctx); cancelErr != nil {
		err = fmt.Errorf("%w; it could not be cancelled either, so the system may restart: %w", err, cancelErr)
	}
	return err
}

// cancel cancels the timer and confirms that it does not fire any more.
func (opts Options) cancel(ctx context.Context) error {
	cancelErr := opts.timer.cancel(ctx)
	_, err := opts.timer.remaining(ctx)
	switch {
	case errors.Is(err, errFired):
		return errors.New("the test took too long")
	case cancelErr != nil:
		return cancelErr
	case err == nil:
		return errors.New("it is still active")
	case errors.Is(err, ErrNotArmed):
		return nil
	default:
		return err
	}
}

// runCommand runs the command and returns its exit status in the way of a shell. A terminal sends SIGINT and SIGQUIT to
// the command, too. SIGTERM and SIGHUP are forwarded.
func runCommand(cmd *exec.Cmd, signals <-chan os.Signal, logf func(string, ...any)) int {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		logf("The test could not be started: %v", err)
		if errors.Is(err, os.ErrPermission) {
			return 126
		}
		return 127
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		cmd.Wait() // the status is evaluated below
	}()
	for {
		select {
		case s := <-signals:
			if s == syscall.SIGTERM || s == syscall.SIGHUP {
				cmd.Process.Signal(s) // fails only if the process has just ended
			}
		case <-done:
			status := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if status.Signaled() {
				return 128 + int(status.Signal())
			}
			return status.ExitStatus()
		}
	}
}

// reportTimer explains when the system restarts and how to prevent it.
func (opts Options) reportTimer(ctx context.Context) {
	remaining, err := opts.timer.remaining(ctx)
	switch {
	case err == nil:
		opts.Logf("The reboot timer stays armed. The system restarts in %v. If this is not necessary, cancel it with: "+
			"systemctl stop %s.timer", remaining.Round(time.Second), Unit)
	case errors.Is(err, errFired):
		opts.Logf("The reboot timer has fired. The system is restarting.")
	default:
		opts.Logf("The state of the reboot timer is unknown: %v", err)
	}
}
