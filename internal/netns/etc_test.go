package netns

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestEscapeOverlayPath(t *testing.T) {
	if got, want := escapeOverlayPath(`/a,b\c/d=e:f`), `/a\,b\\c/d=e:f`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestValidateFiles(t *testing.T) {
	for path, valid := range map[string]bool{
		"/etc/resolv.conf": true, "/etc/ssl/openssl.cnf": true, "/etc": false, "/etc/": false, "/etcetera": false,
		"/etc/../root/.bashrc": false, "etc/passwd": false, "/home/user/file": false, "": false,
	} {
		if err := validateFiles(map[string]File{path: {}}); (err == nil) != valid {
			t.Errorf("%q: got the error %v, want valid = %v", path, err, valid)
		}
	}
}

func TestReplaceFiles(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077)) // The permissions must not depend on it.
	directory := t.TempDir()
	host := filepath.Join(t.TempDir(), "host")
	if err := os.WriteFile(host, []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(host, filepath.Join(directory, "link")); err != nil {
		t.Fatal(err)
	}
	opened, err := openPath(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	e := &etc{directory: opened, pinned: make(map[string]bool)}

	// A program that is reading the file while it is replaced only sees the old version.
	old, err := os.Create(filepath.Join(directory, "file"))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, err := old.WriteString("old"); err != nil {
		t.Fatal(err)
	}

	for i, name := range []string{"file", "link", "link", "new/directory/file"} {
		mode, content := []fs.FileMode{0o644, 0o600}[i%2], []string{"new", "a longer text"}[i%2]
		if err := e.replace(map[string]File{"/etc/" + name: {Content: []byte(content), Mode: mode}}); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != mode {
			t.Errorf("%s has the mode %v, want %v", path, info.Mode(), mode)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Errorf("%s contains %q (%v)", path, got, err)
		}
	}
	if content, err := os.ReadFile(host); err != nil || string(content) != "host" {
		t.Errorf("the target of the link has changed: %q (%v)", content, err)
	}
	buffer := make([]byte, 10)
	if n, _ := old.ReadAt(buffer, 0); string(buffer[:n]) != "old" {
		t.Errorf("the old version has changed: %q", buffer[:n])
	}

	// The directory of the file can be a link, but not to a directory of the host.
	for name, target := range map[string]string{"linked": filepath.Dir(host), "relative": "../" + filepath.Base(directory) + "/new", "inside": "new/directory"} {
		if err := os.Symlink(target, filepath.Join(directory, name)); err != nil {
			t.Fatal(err)
		}
		files := map[string]File{"/etc/" + name + "/host": {Content: []byte("changed"), Mode: 0o644}}
		if err := e.replace(files); (err == nil) != (name == "inside") {
			t.Errorf("%s: got the error %v", name, err)
		}
		e.addMounts([]Mount{{Source: "/etc/" + name + "/host", Target: "/other"}}) // Now, it remains the same file.
		e.replace(files)
	}
	if content, err := os.ReadFile(host); err != nil || string(content) != "host" {
		t.Errorf("a file of the host has changed: %q (%v)", content, err)
	}
	if entries, err := os.ReadDir(filepath.Dir(host)); err != nil || len(entries) != 1 {
		t.Errorf("a directory of the host contains %v (%v)", entries, err)
	}
	if content, err := os.ReadFile(directory + "/new/directory/host"); err != nil || string(content) != "changed" {
		t.Errorf("got the content %q (%v) in a linked directory", content, err)
	}

	// If something is mounted, the file remains the same, unless a program has replaced it.
	path := filepath.Join(directory, "file")
	stat := func() os.FileInfo {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	before := stat()
	e.addMounts([]Mount{{Source: "/etc//file", Target: "/other"}})
	for _, content := range []string{"short", "", strings.Repeat("a longer text\n", 1000), "new"} {
		if err := e.replace(map[string]File{"/etc/file": {Content: []byte(content), Mode: 0o600}}); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Errorf("got the content %q (%v), want %q", got, err, content)
		}
	}
	if after := stat(); !os.SameFile(before, after) || after.Mode() != 0o600 {
		t.Errorf("got the file %v, want the same as before: %v", after, before)
	}
	for _, create := range []func() error{
		func() error { return os.Symlink(host, path) }, func() error { return syscall.Mkfifo(path, 0o600) }, func() error { return nil },
	} {
		if err := errors.Join(os.Remove(path), create()); err != nil {
			t.Fatal(err)
		}
		if err := e.replace(map[string]File{"/etc/file": {Content: []byte("restored"), Mode: 0o600}}); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "restored" {
			t.Errorf("got the content %q (%v)", got, err)
		}
	}
	if content, err := os.ReadFile(host); err != nil || string(content) != "host" {
		t.Errorf("the target of a later link has changed: %q (%v)", content, err)
	}

	// Nothing remains after an error.
	if err := os.MkdirAll(filepath.Join(directory, "busy/x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := e.replace(map[string]File{"/etc/busy": {}}); err == nil || !strings.HasPrefix(err.Error(), "cannot replace /etc/busy: ") {
		t.Errorf("got the error %v when replacing a directory", err)
	}
	if files, err := filepath.Glob(filepath.Join(directory, ".*")); err != nil || files != nil {
		t.Errorf("temporary files remain: %q (%v)", files, err)
	}
	if err := e.replace(map[string]File{"/home/file": {}}); err == nil {
		t.Error("a file outside of /etc has been replaced")
	}
}

func TestPinnedFiles(t *testing.T) {
	e, err := newEtc("", false)
	if err != nil {
		t.Fatal(err)
	}
	e.addMounts([]Mount{
		{Target: "/", Type: "tmpfs"}, {Source: "/etc", Target: "/etc"}, {Source: "/etc/a", Target: "/x"}, {Source: "/etc/b", Target: "/y", Original: true},
		{Source: "/etc/c", Target: "/z", Link: true}, {Target: "/etc/d", Deny: true}, {Source: "/home/file", Target: "/etc/e"},
	})
	e.addMounts([]Mount{{Source: "/etc//f/", Target: "/later"}})
	for path, want := range map[string]bool{"/etc/a": true, "/etc/b": false, "/etc/c": false, "/etc/d": true, "/etc/e": true, "/etc/f": true, "/etc/g": false} {
		if got := e.pinned[path]; got != want {
			t.Errorf("%s: got %t, want %t", path, got, want)
		}
	}
}
