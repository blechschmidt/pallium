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
