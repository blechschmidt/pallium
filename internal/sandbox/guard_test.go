package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestGuard(t *testing.T) {
	directory := newHost(t,
		"/same", "/same directory/file", "/renamed", "/moved/file", "/parent/directory/file", "/deleted", "/deleted directory/file", "/replaced",
		"/renamed and replaced", "/odd", "/linked", "/other/",
	).root
	in := func(name string) string { return filepath.Join(directory, name) }
	if err := os.Symlink("missing", in("link")); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, name := range []string{
		"same", "same directory", "renamed", "moved", "parent/directory/file", "deleted", "deleted directory", "replaced", "renamed and replaced",
		"odd", "linked", "link", "missing",
	} {
		paths = append(paths, in(name))
	}
	g := newGuard(paths)
	if err := errors.Join(
		os.Rename(in("renamed"), in("new name")),
		os.Rename(in("moved"), in("other/moved")),
		os.Rename(in("parent"), in("ancestor")),
		os.Remove(in("deleted")),
		os.RemoveAll(in("deleted directory")),
		os.WriteFile(in("temporary"), nil, 0o600), os.Rename(in("temporary"), in("replaced")),
		os.Rename(in("renamed and replaced"), in("hidden")), os.WriteFile(in("renamed and replaced"), nil, 0o600),
		os.Rename(in("odd"), in("odd (deleted)")),
		os.Link(in("linked"), in("backup")), os.Remove(in("linked")), // Only the user of the host can create this link.
		os.WriteFile(in("same directory/new"), nil, 0o600),
	); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, move := range [][2]string{
		{"renamed", "new name"}, {"moved", "other/moved"}, {"parent/directory/file", "ancestor/directory/file"},
		{"renamed and replaced", "hidden"}, {"odd", "odd (deleted)"},
	} {
		want = append(want, fmt.Sprintf("%s, which the profile excludes, is now at %s.", in(move[0]), in(move[1])))
	}
	got := g.close()
	if !slices.EqualFunc(got, want, strings.HasPrefix) {
		t.Errorf("got the warnings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if again := g.close(); again != nil {
		t.Errorf("got the warnings %q for the second time", again)
	}
}

// TestGuardLongPath moves a file to a path that is too long for most system calls.
func TestGuardLongPath(t *testing.T) {
	directory := newHost(t, "/secret").root
	g := newGuard([]string{directory + "/secret"})
	defer g.close()
	where, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	for range unix.PathMax/unix.NAME_MAX + 1 {
		name := strings.Repeat("x", unix.NAME_MAX)
		if err := where.Mkdir(name, 0o700); err != nil {
			t.Fatal(err)
		}
		next, err := where.OpenRoot(name)
		where.Close()
		if err != nil {
			t.Fatal(err)
		}
		where = next
	}
	defer where.Close()
	below, err := where.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer below.Close()
	if err := unix.Renameat(unix.AT_FDCWD, directory+"/secret", int(below.Fd()), "new"); err != nil {
		t.Fatal(err)
	}
	want := directory + "/secret, which the profile excludes, is now at a path with more than 4095 bytes."
	if got := g.close(); len(got) != 1 || !strings.HasPrefix(got[0], want) {
		t.Errorf("got the warnings %q, want %q", got, want)
	}
}

func TestGuardLimit(t *testing.T) {
	directory := t.TempDir()
	var paths []string
	for range maxGuarded + 10 {
		paths = append(paths, directory)
	}
	g := newGuard(paths)
	defer g.close()
	if len(g.files) != maxGuarded {
		t.Errorf("%d files are open, want %d", len(g.files), maxGuarded)
	}
}
