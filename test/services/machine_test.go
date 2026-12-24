package services

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOnNewThread(t *testing.T) {
	t.Parallel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var thread int
	if err := onNewThread(func() error {
		thread = unix.Gettid()
		return os.ErrNotExist
	}); err != os.ErrNotExist {
		t.Errorf("got the error %v", err)
	}
	if thread == unix.Gettid() || thread == unix.Getpid() {
		t.Errorf("the function has run on the thread %d", thread)
	}
	// Functions such as t.Fatal end the goroutine. The caller must not wait forever.
	if err := onNewThread(func() error {
		runtime.Goexit()
		return nil
	}); err == nil {
		t.Error("there is no error when the function ends its goroutine")
	}
}

// The files in /etc of a machine can be links to files that belong to the system, for example /etc/resolv.conf.
func TestReplaceFileDoesNotFollowLinks(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	system, link := filepath.Join(directory, "system"), filepath.Join(directory, "etc", "link")
	for _, err := range []error{
		os.WriteFile(system, []byte("unchanged"), 0o600), os.Mkdir(filepath.Dir(link), 0o700), os.Symlink(system, link),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for path, mode := range map[string]os.FileMode{link: 0o666, filepath.Join(directory, "new", "file"): 0o600} {
		if err := replaceFile(path, "new content", mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != mode { // even if the umask forbids some of the permissions
			t.Errorf("%s has the mode %v, want %v", path, info.Mode(), mode)
		}
		if content, err := os.ReadFile(path); err != nil || string(content) != "new content" {
			t.Errorf("%s contains %q, error: %v", path, content, err)
		}
	}
	if content, err := os.ReadFile(system); err != nil || string(content) != "unchanged" {
		t.Errorf("the file of the system contains %q, error: %v", content, err)
	}
}

func TestAppendFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "file")
	if err := appendFile(path, "text"); !os.IsNotExist(err) {
		t.Errorf("a missing file leads to the error %v", err)
	}
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := appendFile(path, "second\n"); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "first\nsecond\n" {
		t.Errorf("the file contains %q, error: %v", content, err)
	}
}

// Nothing that is meant for a machine may happen on the system when the machine does not exist anymore.
func TestClosedMachine(t *testing.T) {
	t.Parallel()
	m := &Machine{Name: "client"}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"Do": m.Do(func() error {
			t.Error("the function has run on another machine")
			return nil
		}),
		"Command":   m.Command(t.Context(), "true").Run(),
		"CommandAs": m.CommandAs(t.Context(), account, "true").Run(),
	} {
		if err == nil || !strings.Contains(err.Error(), "client does not exist") {
			t.Errorf("%s: got the error %v", name, err)
		}
	}
}
