package sysutil

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWithShortPath(t *testing.T) {
	directory := filepath.Join(t.TempDir(), strings.Repeat("long", 50))
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "file")
	if err := WithShortPath(path, func(short string) error {
		if len(short) > 50 {
			t.Errorf("got the path %s", short)
		}
		return os.WriteFile(short, []byte("content"), 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "content" {
		t.Errorf("got the content %q (%v)", content, err)
	}
	failure := errors.New("failure")
	if err := WithShortPath(path, func(string) error { return failure }); err != failure {
		t.Errorf("got the error %v, want that of the function", err)
	}
	if err := WithShortPath(directory+"/missing/file", func(string) error { return nil }); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got the error %v for a missing directory", err)
	}
}

func TestWorkingDirectory(t *testing.T) {
	directory := t.TempDir()
	t.Chdir(directory)
	for _, mode := range []os.FileMode{0o700, 0} {
		if err := os.Chmod(directory, mode); err != nil {
			t.Fatal(err)
		}
		if got, err := WorkingDirectory(); err != nil || got != directory {
			t.Errorf("mode %v: got the directory %q (%v), want %q", mode, got, err, directory)
		}
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(directory); err != nil {
		t.Fatal(err)
	}
	if got, err := WorkingDirectory(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got %q (%v) for a directory that does not exist any more", got, err)
	}
}
