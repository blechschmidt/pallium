package sysutil

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

// waitInterval is the time between two attempts.
const waitInterval = 50 * time.Millisecond

// WaitForFile waits until a file exists, for example the socket of an external program.
func WaitForFile(ctx context.Context, path string) error {
	ticker := time.NewTicker(waitInterval)
	defer ticker.Stop()
	for {
		_, err := os.Stat(path)
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s has not appeared: %w", path, context.Cause(ctx))
		case <-ticker.C:
		}
	}
}

// WaitFor waits until a condition is true, or until the end of the context. It checks the condition again after each
// interval. The result says whether the condition is true.
func WaitFor(ctx context.Context, interval time.Duration, condition func() bool) bool {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for !condition() {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
	return true
}

// WaitWithProgress is like [WaitFor], but it gives up as soon as there has been no progress for the time of patience. The
// first result of the function has to change whenever there is progress, and the second one says whether it is complete.
func WaitWithProgress[State comparable](
	ctx context.Context, interval, patience time.Duration, check func() (state State, complete bool),
) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := time.AfterFunc(patience, cancel)
	defer timer.Stop()
	var last State
	return WaitFor(ctx, interval, func() bool {
		state, complete := check()
		if state != last {
			last = state
			timer.Reset(patience)
		}
		return complete
	})
}
