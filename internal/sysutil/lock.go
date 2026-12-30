package sysutil

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// lockInterval is the time between two attempts to get a lock.
const lockInterval = 10 * time.Millisecond

// OpenLocked opens a file, which it creates if necessary, and waits until it has an exclusive lock on it. Closing the
// file removes the lock. The kernel does the same if the process ends.
func OpenLocked(ctx context.Context, path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	err = waitForLock(ctx, func() (bool, error) { return TryLock(file) })
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("cannot lock %s: %w", path, err)
	}
	return file, nil
}

// TryLock tries to get an exclusive lock on a file. It returns false if another process has a lock on it.
func TryLock(file *os.File) (bool, error) {
	return tryFlock(file, unix.LOCK_EX)
}

// TryLockShared tries to get a shared lock on a file. Several processes can have one at the same time, but only while none of
// them has an exclusive lock.
func TryLockShared(file *os.File) (bool, error) {
	return tryFlock(file, unix.LOCK_SH)
}

// LockShared waits until it has a shared lock on a file.
func LockShared(ctx context.Context, file *os.File) error {
	return waitForLock(ctx, func() (bool, error) { return TryLockShared(file) })
}

// waitForLock calls a function until it reports success. Waiting in the kernel could not be cancelled.
func waitForLock(ctx context.Context, try func() (bool, error)) error {
	for {
		if locked, err := try(); locked || err != nil {
			return err
		}
		select {
		case <-time.After(lockInterval):
		case <-ctx.Done():
			return fmt.Errorf("another process uses it: %w", context.Cause(ctx))
		}
	}
}

// tryFlock tries to get a lock on a file, or to change the kind of an existing one.
func tryFlock(file *os.File, kind int) (bool, error) {
	for {
		err := unix.Flock(int(file.Fd()), kind|unix.LOCK_NB)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, unix.EWOULDBLOCK):
			return false, nil
		case !errors.Is(err, unix.EINTR):
			return false, os.NewSyscallError("flock", err)
		}
	}
}
