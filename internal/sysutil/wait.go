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
