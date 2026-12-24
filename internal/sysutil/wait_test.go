package sysutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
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
