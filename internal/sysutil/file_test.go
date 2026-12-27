package sysutil

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReadRegularFile(t *testing.T) {
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	for name, content := range map[string]string{"empty": "", "short": "12", "limit": "123", "long": "1234"} {
		if err := os.WriteFile(path(name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mkfifo(path("pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("short", path("link")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{path("empty"): "", path("short"): "12", path("limit"): "123", path("link"): "12"} {
		if got, err := ReadRegularFile(name, 3); err != nil || got == nil || string(got) != want {
			t.Errorf("%s: got %q (%v), want %q", name, got, err, want)
		}
	}
	for _, name := range []string{path("missing"), path("short/file"), path("pipe"), os.DevNull, directory} {
		if got, err := ReadRegularFile(name, 3); err != nil || got != nil {
			t.Errorf("%s: got %q (%v), want nothing", name, got, err)
		}
	}
	if _, err := ReadRegularFile(path("long"), 3); err == nil || err.Error() != path("long")+" has more than 3 bytes" {
		t.Errorf("got the error %v for a long file", err)
	}
}
