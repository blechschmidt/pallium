package services

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// pollInterval is the time between two attempts to use a server that is starting.
	pollInterval = 50 * time.Millisecond
	// attemptTimeout limits a single attempt, and readyTimeout all attempts together.
	attemptTimeout = 20 * time.Second
	readyTimeout   = 2 * time.Minute
	// stopTimeout is the time that a daemon gets to end after SIGTERM. After that, it is killed.
	stopTimeout = 5 * time.Second
	// logLines is the number of lines that an error message contains from the end of a log.
	logLines = 20
)

// A daemon is a program that runs on a machine in the background.
type daemon struct {
	name    string
	process *sysutil.Process
	logPath string
}

// initScript runs a program and passes on SIGTERM to it. It is the first process of a PID namespace, so when it ends,
// the kernel kills all others in the namespace, even daemons that a program has started.
//
// The program itself is not the first process, because that ignores SIGTERM by default. Moreover, the kernel kills the
// first process when the lab ends unexpectedly, but this does not work for programs that give up their root privileges.
const initScript = `pid= stop=
trap 'stop=1; [ -z "$pid" ] || kill -TERM $pid' TERM
"$@" &
pid=$!
[ -z "$stop" ] || kill -TERM $pid
while wait $pid; status=$?; [ $status -gt 128 ] && kill -0 $pid 2> /dev/null; do :; done
exit $status`

// startDaemon starts a program on a machine. Its output goes to a log with the given name.
func (l *Lab) startDaemon(m *Machine, name, program string, args ...string) (*daemon, error) {
	directory, err := l.addDirectory("logs")
	if err != nil {
		return nil, err
	}
	d := &daemon{name: name, logPath: filepath.Join(directory, name+".log")}
	log, err := os.OpenFile(d.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	defer log.Close()
	cmd := m.Command(context.Background(), "sh", append([]string{"-c", initScript, "sh", program}, args...)...)
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
	if d.process, err = sysutil.Start(cmd); err != nil {
		return nil, fmt.Errorf("cannot start %s: %w", name, err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.daemons = append(l.daemons, d)
	return d, nil
}

// waitUntil repeats an attempt until it succeeds, for example to connect to the daemon. If the daemon ends or the
// context expires, the error contains the end of the log.
func (d *daemon) waitUntil(ctx context.Context, attempt func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	var previous error
	for {
		// If the daemon has ended, the last attempt can still succeed, for example because of its last message.
		ended := d.hasEnded()
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		err := attempt(attemptCtx)
		cancel()
		if err != nil && ctx.Err() != nil && previous != nil {
			err = previous // This attempt was interrupted, so its own error does not explain anything.
		}
		previous = err
		switch {
		case err == nil:
			return nil
		case ended:
			return fmt.Errorf("%s has ended (%v): %w%s", d.name, d.process.Wait(), err, d.endOfLog())
		}
		select {
		case <-d.process.Done():
		case <-ctx.Done():
			return fmt.Errorf("%s is not ready: %w: %w%s", d.name, context.Cause(ctx), err, d.endOfLog())
		case <-time.After(pollInterval):
		}
	}
}

func (d *daemon) hasEnded() bool {
	select {
	case <-d.process.Done():
		return true
	default:
		return false
	}
}

// waitForLog waits until the log of the daemon contains a text.
func (d *daemon) waitForLog(ctx context.Context, text string) error {
	return d.waitUntil(ctx, func(context.Context) error {
		log, err := d.log()
		if err == nil && !strings.Contains(log, text) {
			err = fmt.Errorf("the log does not contain %q", text)
		}
		return err
	})
}

// log returns everything that the daemon has written so far.
func (d *daemon) log() (string, error) {
	content, err := os.ReadFile(d.logPath)
	return string(content), err
}

// endOfLog returns the last lines of the log for an error message.
func (d *daemon) endOfLog() string {
	log, err := d.log()
	if err != nil {
		return fmt.Sprintf(". Its log cannot be read: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(log), "\n")
	return ". Its log ends with:\n" + strings.Join(lines[max(0, len(lines)-logLines):], "\n")
}

// stop ends the daemon and all processes that it has started.
func (d *daemon) stop() error {
	if err := d.process.Stop(stopTimeout); err != nil {
		return fmt.Errorf("cannot stop %s: %w", d.name, err)
	}
	return nil
}

func (l *Lab) stopDaemons() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	errs := make([]error, len(l.daemons))
	stops := make([]func(context.Context) error, len(l.daemons))
	for i, d := range l.daemons {
		stops[i] = func(context.Context) error {
			errs[i] = d.stop()
			return nil
		}
	}
	return errors.Join(append(errs, inParallel(context.Background(), stops...))...)
}
