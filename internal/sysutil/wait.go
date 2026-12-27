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
//
// Only a check can be the reason to give up. If the current process has been stopped or has not got any processor time,
// it therefore takes into account what others have achieved in the meantime.
func WaitWithProgress[State comparable](
	ctx context.Context, interval, patience time.Duration, check func() (state State, complete bool),
) (complete bool) {
	var last State
	progress := time.Now()
	WaitFor(ctx, interval, func() bool {
		var state State
		if state, complete = check(); state != last {
			last, progress = state, time.Now()
		}
		return complete || time.Since(progress) >= patience
	})
	return complete
}

// Background is something that must not end before the session.
type Background interface {
	Done() <-chan struct{}
	// Wait returns the reason for the end.
	Wait() error
}

// AwaitReady waits until the function returns true, which it calls at regular intervals. The program must not end before.
func AwaitReady(ctx context.Context, program Background, interval time.Duration, isReady func() (bool, error)) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		ready, err := isReady()
		select {
		case <-program.Done(): // This can also be the reason for an error of the function.
			return program.Wait()
		default:
		}
		if ready || err != nil {
			return err
		}
		select {
		case <-program.Done():
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-ticker.C:
		}
	}
}
