package sysutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestWaitForFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "socket")

	ctx, cancel := context.WithTimeout(t.Context(), waitInterval)
	defer cancel()
	err := WaitForFile(ctx, path)
	if want := path + " has not appeared: context deadline exceeded"; err == nil || err.Error() != want {
		t.Errorf("got the error %v for a missing file, want %q", err, want)
	}

	time.AfterFunc(waitInterval*3/2, func() {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel = context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := WaitForFile(ctx, path); err != nil {
		t.Error(err)
	}
	// An error that waiting cannot solve must be reported immediately.
	if err := WaitForFile(ctx, filepath.Join(path, "file")); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got the error %v for a path below a file", err)
	}
}

func TestWaitWithProgress(t *testing.T) {
	const patience = time.Second
	for _, test := range []struct {
		name string
		// check gets the number of earlier checks and the time since the beginning.
		check       func(checks int, elapsed time.Duration) (state int, complete bool)
		want        bool
		wantWaiting time.Duration
	}{
		{"complete", func(int, time.Duration) (int, bool) { return 1, true }, true, 0},
		{"no progress", func(int, time.Duration) (int, bool) { return 1, false }, false, patience},
		{"nothing from the beginning", func(int, time.Duration) (int, bool) { return 0, false }, false, patience},
		{"end of the progress", func(_ int, elapsed time.Duration) (int, bool) {
			return int(min(elapsed, 3*patience)), false
		}, false, 4 * patience},
		{"rare progress", func(_ int, elapsed time.Duration) (int, bool) {
			return int(elapsed / (patience * 9 / 10)), elapsed >= 5*patience
		}, true, 5 * patience},
		// It does not count that the current process itself has been stopped.
		{"progress between late checks", func(checks int, _ time.Duration) (int, bool) {
			time.Sleep(2 * patience)
			return checks + 1, checks == 19
		}, true, 40 * patience},
		{"no progress between late checks", func(int, time.Duration) (int, bool) {
			time.Sleep(2 * patience)
			return 1, false
		}, false, 4 * patience},
		{"end of the context", func(checks int, _ time.Duration) (int, bool) { return checks, false }, false, 100 * patience},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 100*patience)
				defer cancel()
				start, checks := time.Now(), 0
				got := WaitWithProgress(ctx, patience/10, patience, func() (state int, complete bool) {
					state, complete = test.check(checks, time.Since(start))
					checks++
					return state, complete
				})
				if waited := time.Since(start); got != test.want || waited != test.wantWaiting {
					t.Errorf("got %v after %v, want %v after %v", got, waited, test.want, test.wantWaiting)
				}
			})
		})
	}
}

// background is a program that ends when somebody closes the channel.
type background struct {
	done   chan struct{}
	reason error
}

func (b background) Done() <-chan struct{} { return b.done }

func (b background) Wait() error { <-b.done; return b.reason }

func TestAwaitReady(t *testing.T) {
	ended, failure := errors.New("ended"), errors.New("failure")
	for name, test := range map[string]struct {
		end     time.Duration // of the program
		timeout time.Duration
		ready   func(call int) (bool, error)
		want    error
		calls   int
		waiting time.Duration
	}{
		"at once": {time.Hour, time.Hour, func(int) (bool, error) { return true, nil }, nil, 1, 0},
		"later":   {time.Hour, time.Hour, func(call int) (bool, error) { return call == 4, nil }, nil, 4, 3 * time.Second},
		"error":   {time.Hour, time.Hour, func(call int) (bool, error) { return false, failure }, failure, 1, 0},
		"timeout": {
			time.Hour, 2500 * time.Millisecond, func(int) (bool, error) { return false, nil }, context.DeadlineExceeded, 3, 2500 * time.Millisecond,
		},
		"end": {2500 * time.Millisecond, time.Hour, func(int) (bool, error) { return false, nil }, ended, 4, 2500 * time.Millisecond},
		"error before the end": {
			2 * time.Second, time.Hour, func(call int) (bool, error) { time.Sleep(1500 * time.Millisecond); return false, failure }, failure, 1,
			1500 * time.Millisecond,
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), test.timeout)
				defer cancel()
				program := background{make(chan struct{}), ended}
				timer := time.AfterFunc(test.end, func() { close(program.done) })
				defer timer.Stop()
				start, calls := time.Now(), 0
				err := AwaitReady(ctx, program, time.Second, func() (bool, error) { calls++; return test.ready(calls) })
				if waited := time.Since(start); err != test.want || calls != test.calls || waited != test.waiting {
					t.Errorf("got the error %v after %d calls and %v, want %v after %d and %v", err, calls, waited, test.want, test.calls, test.waiting)
				}
			})
		})
	}
	program := background{make(chan struct{}), ended}
	close(program.done)
	if err := AwaitReady(t.Context(), program, time.Hour, func() (bool, error) { return false, failure }); err != ended {
		t.Errorf("got the error %v of the function, want the reason for the end", err)
	}
}
