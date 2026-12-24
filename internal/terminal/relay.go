package terminal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	bufferSize = 32 << 10
	// finalDelay is how long the relay waits for further output after the program has ended. The kernel passes the output
	// of a terminal on in the background, so it can arrive later than the news that the program has ended.
	finalDelay = 100 * time.Millisecond
	// finalOutput is the amount of output that can still come from the program itself after it has ended. The kernel
	// stores less than that. Everything beyond comes from other processes, which could go on forever.
	finalOutput = 64 << 10
	// reopenDelay is the time between two attempts to read from a terminal that no process has open.
	reopenDelay = 50 * time.Millisecond
	// foregroundInterval is the time between two checks whether a background job has come to the foreground. The kernel
	// does not report that, and shells such as zsh do not either if the job has not been stopped.
	foregroundInterval = 250 * time.Millisecond
)

// Relay connects the terminal of the user with a pseudoterminal.
type Relay struct {
	input, output *os.File
	controller    *os.File
	restore       func() error // nil if the relay has never changed the mode of the terminal

	cancel     *os.File       // Closing it ends the goroutine that reads the input.
	changes    chan os.Signal // gets a signal if the size or the mode of the user's terminal may have changed
	ready      atomic.Bool    // whether the terminals are set up for input to the program
	background sync.WaitGroup // all goroutines except for the one that writes the output
	ended      atomic.Bool    // whether the program has ended
	written    chan error     // gets the result of writing the output
}

// Attach puts the terminal of the user into raw mode and starts to copy data between it and a pseudoterminal in both
// directions. It passes changes of the size on, too.
//
// While the current process is a background job of the user's shell, the relay copies only the output, because the input
// is for the shell. The kernel would stop a job that reads it or changes the mode of the terminal.
//
// Call End to undo this. The caller still has to close the controller.
func Attach(input, output, controller *os.File) (*Relay, error) {
	cancelled, cancel, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	r := &Relay{
		input: input, output: output, controller: controller, cancel: cancel, changes: make(chan os.Signal, 1),
		written: make(chan error, 1),
	}
	// If the user stops the front end, the shell sets its own mode. SIGCONT is the opportunity to change it again.
	signal.Notify(r.changes, syscall.SIGWINCH, syscall.SIGCONT)
	if err := r.setUp(); err != nil {
		signal.Stop(r.changes)
		cancelled.Close()
		cancel.Close()
		return nil, err
	}
	r.background.Go(r.followTerminal)
	r.background.Go(func() {
		defer cancelled.Close()
		r.copyInput(cancelled)
	})
	go func() { r.written <- r.copyOutput() }()
	return r, nil
}

// End writes the remaining output of the program, which must have ended, and restores the mode of the terminal.
func (r *Relay) End() error {
	r.ended.Store(true)
	r.controller.SetReadDeadline(time.Now().Add(finalDelay)) // interrupts a waiting call
	err := <-r.written
	signal.Stop(r.changes)
	close(r.changes)
	r.cancel.Close()
	r.controller.SetWriteDeadline(time.Now())
	r.background.Wait()
	if r.restore != nil && InForeground(r.input) { // In the background, the shell has already set its own mode.
		err = errors.Join(err, r.restore())
	}
	return err
}

// setUp gives the terminal of the program the size of the user's terminal. In the foreground, it puts the latter into
// raw mode.
func (r *Relay) setUp() error {
	foreground := InForeground(r.input)
	if foreground {
		restore, err := MakeRaw(r.input)
		if err != nil {
			return err
		}
		if r.restore == nil {
			r.restore = restore
		}
	}
	if size, err := GetSize(r.input); err == nil {
		SetSize(r.controller, size)
	}
	r.ready.Store(foreground)
	return nil
}

// followTerminal sets the terminals up again after changes.
func (r *Relay) followTerminal() {
	for {
		var check <-chan time.Time
		if !r.ready.Load() {
			check = time.After(foregroundInterval)
		}
		select {
		case _, ok := <-r.changes:
			if !ok {
				return
			}
		case <-check:
		}
		r.setUp() // An error means that the terminal of the user is gone.
	}
}

// copyInput does not simply call Read, which cannot be interrupted. The call would remain after the end of the program
// and take away input that is meant for the next one.
func (r *Relay) copyInput(cancelled *os.File) {
	input := int(r.input.Fd())
	buffer := make([]byte, bufferSize)
	mayRead := func() bool { return r.ready.Load() && InForeground(r.input) }
	for {
		files := []unix.PollFd{{Fd: int32(cancelled.Fd()), Events: unix.POLLIN}, {Fd: int32(input), Events: unix.POLLIN}}
		timeout := -1
		if !mayRead() {
			files, timeout = files[:1], int(foregroundInterval.Milliseconds())
		}
		if _, err := unix.Poll(files, timeout); err != nil && !errors.Is(err, unix.EINTR) {
			return
		}
		if files[0].Revents != 0 {
			return
		}
		if len(files) == 1 || files[1].Revents == 0 || !mayRead() {
			continue
		}
		n, err := unix.Read(input, buffer)
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			continue
		case err != nil, n == 0: // The terminal has been closed. The kernel sends SIGHUP to the front end.
			return
		}
		if _, err := r.controller.Write(buffer[:n]); err != nil {
			return
		}
	}
}

func (r *Relay) copyOutput() error {
	buffer := make([]byte, bufferSize)
	var writeErr error
	for remaining := finalOutput; remaining > 0; {
		ended := r.ended.Load()
		if ended {
			// Each call gets the whole time, because writing can take longer if the terminal of the user is slow.
			r.controller.SetReadDeadline(time.Now().Add(finalDelay))
		}
		n, err := r.controller.Read(buffer)
		if ended {
			remaining -= n
		}
		if n > 0 && writeErr == nil {
			// After an error, the output is still read, because the program would have to wait otherwise.
			_, writeErr = r.output.Write(buffer[:n])
		}
		switch {
		case err == nil:
		case !ended && r.ended.Load(): // End has interrupted the call. There may be more output.
		case ended:
			return outputError(err, writeErr)
		case errors.Is(err, unix.EIO): // No process has the terminal open, but the program can open it again.
			time.Sleep(reopenDelay)
		default:
			return outputError(err, writeErr)
		}
	}
	return outputError(nil, writeErr)
}

// outputError combines the errors of copying the output, except for those that only mean its end.
func outputError(readErr, writeErr error) error {
	if errors.Is(readErr, unix.EIO) || errors.Is(readErr, os.ErrDeadlineExceeded) || errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if err := errors.Join(readErr, writeErr); err != nil {
		return fmt.Errorf("cannot copy the output of the program: %w", err)
	}
	return nil
}
