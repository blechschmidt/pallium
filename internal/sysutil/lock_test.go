package sysutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	first, err := OpenLocked(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := OpenLocked(ctx, path); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), path) {
		t.Errorf("the lock of another process: got the error %v", err)
	}

	time.AfterFunc(50*time.Millisecond, func() { first.Close() })
	second, err := OpenLocked(t.Context(), path)
	if err != nil {
		t.Fatalf("the lock has been released: %v", err)
	}
	second.Close()

	link := path + "-link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocked(t.Context(), link); !errors.Is(err, unix.ELOOP) {
		t.Errorf("a symbolic link: got the error %v", err)
	}
}

// TestLockShared checks that the last user of a file finds out that there is no other one.
func TestLockShared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	open := func() *os.File {
		file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		return file
	}
	users := []*os.File{open(), open()}
	for i, user := range users {
		if alone, err := TryLock(user); err != nil || alone != (i == 0) {
			t.Errorf("user %d is alone: %t (%v)", i, alone, err)
		}
		if err := LockShared(t.Context(), user); err != nil {
			t.Fatal(err)
		}
	}
	for i, user := range users {
		if alone, err := TryLock(user); err != nil || alone != (i == 1) {
			t.Errorf("at the end, user %d is alone: %t (%v)", i, alone, err)
		}
		if i == 0 {
			user.Close()
		}
	}

	// The last user has an exclusive lock now.
	other := open()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := LockShared(ctx, other); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got the error %v while there is an exclusive lock", err)
	}
	time.AfterFunc(50*time.Millisecond, func() { users[1].Close() })
	if err := LockShared(t.Context(), other); err != nil {
		t.Errorf("the exclusive lock has been released: %v", err)
	}
}
