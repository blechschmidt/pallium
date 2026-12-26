package sysutil

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWatchDirectories(t *testing.T) {
	directory, other := t.TempDir(), t.TempDir()
	events, err := WatchDirectories(unix.IN_CLOSE_WRITE, directory, filepath.Join(directory, "missing"), other)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	buffer := make([]byte, 4<<10)
	for _, path := range []string{filepath.Join(directory, "first"), filepath.Join(other, "second")} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		size, err := events.Read(buffer)
		if err != nil || !bytes.Contains(buffer[:size], []byte(filepath.Base(path)+"\x00")) {
			t.Errorf("got %q and the error %v, want an event for %s", buffer[:size], err, path)
		}
	}
	if err := os.Remove(filepath.Join(directory, "first")); err != nil { // This is another kind of event.
		t.Fatal(err)
	}
	if err := events.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if size, err := events.Read(buffer); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("got %q and the error %v, want no event", buffer[:size], err)
	}

	file := filepath.Join(other, "second")
	if _, err := WatchDirectories(unix.IN_CREATE, directory, file); !errors.Is(err, unix.ENOTDIR) {
		t.Errorf("got the error %v for a file", err)
	} else if path := (*fs.PathError)(nil); !errors.As(err, &path) || path.Path != file {
		t.Errorf("the error %q does not contain the path", err)
	}
}
