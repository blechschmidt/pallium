package sysutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestTempDir(t *testing.T) {
	parent := t.TempDir()
	t.Setenv("TMPDIR", parent)
	defer syscall.Umask(syscall.Umask(0)) // The permissions must not depend on it.
	for _, argument := range []string{"", parent} {
		var cleanup Cleanup
		path, err := TempDir(argument, &cleanup)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(path) != parent {
			t.Errorf("got the directory %s, want one in %s", path, parent)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != fs.ModeDir|0o700 {
			t.Errorf("got the permissions %v, want access only for the owner", info.Mode())
		}
		if err := os.MkdirAll(filepath.Join(path, "a/b"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "a/file"), []byte("content"), 0o400); err != nil {
			t.Fatal(err)
		}
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the directory still exists after the cleanup: %v", err)
		}
	}
	if _, err := TempDir(filepath.Join(parent, "missing"), new(Cleanup)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got the error %v for a missing parent directory", err)
	}
}
