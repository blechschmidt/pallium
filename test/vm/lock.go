package vm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// tryLock takes an exclusive lock on a file, which is created if necessary. It returns nil if somebody else holds the
// lock. Closing the file releases the lock, and so does the end of the process.
func tryLock(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, nil
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return f, nil
}

// lock waits until it gets an exclusive lock on a file. If this takes a while, it reports what it waits for.
func (h *Harness) lock(ctx context.Context, path, purpose string) (*os.File, error) {
	report := time.Now().Add(3 * time.Second)
	for reported := false; ; {
		f, err := tryLock(path)
		if f != nil || err != nil {
			return f, err
		}
		if !reported && time.Now().After(report) {
			h.logf("Another process is %s. Waiting for it.", purpose)
			reported = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}
