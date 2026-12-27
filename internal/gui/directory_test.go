package gui

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

func TestKeepDirectory(t *testing.T) {
	disableUmask(t)
	const usual = fs.ModeDir | fs.ModeSticky | 0o777
	// newSession returns the function that ends it.
	newSession := func(t *testing.T, path string, root bool) (end func()) {
		t.Helper()
		cleanup := new(sysutil.Cleanup)
		if err := keepDirectory(t.Context(), path, root, cleanup); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := cleanup.Run(); err != nil {
				t.Error(err)
			}
		}
	}
	// check checks the mode, which is zero if there should not be anything.
	check := func(t *testing.T, path string, want fs.FileMode) {
		t.Helper()
		var got fs.FileMode
		if info, err := os.Lstat(path); err == nil {
			got = info.Mode()
		}
		if got != want {
			t.Errorf("got the mode %v, want %v", got, want)
		}
	}
	for name, root := range map[string]bool{"user": false, "root": true} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "x")
			end := newSession(t, path, root)
			check(t, path, usual)
			end()
			check(t, path, 0)

			// The first session creates the directory, and the second one ends earlier.
			end = newSession(t, path, root)
			newSession(t, path, root)()
			check(t, path, usual)
			end()
			check(t, path, 0)

			// The first session ends earlier.
			end = newSession(t, path, root)
			last := newSession(t, path, root)
			end()
			check(t, path, usual)
			last()
			if root { // It could also be that of the system.
				check(t, path, usual)
			} else {
				check(t, path, 0)
				newSession(t, path, root)
			}

			// Another program uses the directory now.
			end = newSession(t, path, root)
			if err := os.WriteFile(filepath.Join(path, "X0"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			end()
			check(t, path, usual)

			// A link does not come from a session.
			link, target := path+"-link", path+"-target"
			if err := errors.Join(os.Mkdir(target, 0o700), os.Symlink(target, link)); err != nil {
				t.Fatal(err)
			}
			newSession(t, link, root)()
			check(t, link, fs.ModeSymlink|0o777)
			check(t, target, fs.ModeDir|0o700)
		})
	}

	t.Run("another user", func(t *testing.T) {
		if os.Getuid() != 0 {
			t.Skip("this requires root privileges")
		}
		path := filepath.Join(t.TempDir(), "x")
		if err := errors.Join(os.Mkdir(path, 0o700), os.Chown(path, 12345, 12345)); err != nil {
			t.Fatal(err)
		}
		newSession(t, path, false)()
		check(t, path, fs.ModeDir|0o700)
	})

	t.Run("removed at the start", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "x")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		other, err := os.Open(path) // that of a session that is about to end
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		if alone, err := sysutil.TryLock(other); err != nil || !alone {
			t.Fatalf("no lock (%v)", err)
		}
		time.AfterFunc(50*time.Millisecond, func() {
			os.Remove(path)
			other.Close()
		})
		end := newSession(t, path, true)
		check(t, path, usual)
		end()
		check(t, path, 0)
	})

	t.Run("many sessions", func(t *testing.T) { // The directory never disappears during one of them.
		path := filepath.Join(t.TempDir(), "x")
		var sessions sync.WaitGroup
		for range 4 {
			sessions.Go(func() {
				for range 1000 {
					cleanup := new(sysutil.Cleanup)
					err := keepDirectory(t.Context(), path, false, cleanup)
					if _, statErr := os.Stat(path); err != nil || statErr != nil {
						t.Errorf("got the errors %v and %v", err, statErr)
					}
					if err := cleanup.Run(); err != nil {
						t.Error(err)
					}
				}
			})
		}
		sessions.Wait()
		check(t, path, 0)
	})

	t.Run("errors", func(t *testing.T) {
		directory := t.TempDir()
		pipe, locked := filepath.Join(directory, "pipe"), filepath.Join(directory, "locked")
		if err := errors.Join(unix.Mkfifo(pipe, 0o600), os.Mkdir(locked, 0o700)); err != nil {
			t.Fatal(err)
		}
		other, err := os.Open(locked)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		if alone, err := sysutil.TryLock(other); err != nil || !alone {
			t.Fatalf("no lock (%v)", err)
		}
		cleanup := new(sysutil.Cleanup)
		for path, want := range map[string]error{pipe: unix.ENOTDIR, filepath.Join(directory, "missing/x"): unix.ENOENT, locked: context.DeadlineExceeded} {
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			if err := keepDirectory(ctx, path, false, cleanup); !errors.Is(err, want) {
				t.Errorf("%s: got the error %v, want %v", path, err, want)
			}
			cancel()
		}
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
		check(t, locked, fs.ModeDir|0o700)
	})
}
