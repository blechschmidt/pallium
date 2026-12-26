package netns

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFormatOptions(t *testing.T) {
	for _, test := range []struct {
		options map[string]string
		want    string
		wantErr string
	}{
		{},
		{options: map[string]string{"mode": "0700"}, want: "mode=0700"},
		{options: map[string]string{"size": "1m", "ro": "", "mode": "0755"}, want: "mode=0755,ro,size=1m"},
		{options: map[string]string{"size": "1m,uid=0"}, wantErr: "the option size=1m,uid=0 must not contain a comma"},
		{options: map[string]string{"ro,uid": "0"}, wantErr: "the option ro,uid=0 must not contain a comma"},
	} {
		got, err := formatOptions(test.options)
		if got != test.want || (err == nil) != (test.wantErr == "") || err != nil && err.Error() != test.wantErr {
			t.Errorf("%v: got (%q, %v), want (%q, %q)", test.options, got, err, test.want, test.wantErr)
		}
	}
}

func TestValidateMounts(t *testing.T) {
	root := Mount{Target: "/", Type: "tmpfs"}
	for _, test := range []struct {
		mounts  []Mount
		wantErr string
	}{
		{mounts: nil},
		{mounts: []Mount{root, {Source: "/usr", Target: "/usr"}, {Type: "tmpfs", Target: "/tmp"}}},
		{mounts: []Mount{{Source: "/usr", Target: "usr"}}, wantErr: "cannot mount /usr at usr: the target must be an absolute path"},
		{mounts: []Mount{{Source: "usr", Target: "/usr"}}, wantErr: "cannot mount usr at /usr: the source must be an absolute path"},
		{mounts: []Mount{{Target: "/usr"}}, wantErr: "cannot mount  at /usr: the source must be an absolute path"},
		{mounts: []Mount{{Type: "tmpfs", Target: "/tmp"}, {Type: "tmpfs", Target: "//"}},
			wantErr: "cannot mount tmpfs file system at //: only the first mount can replace the root directory"},
		{mounts: []Mount{{Type: "tmpfs", Target: "/tmp", Options: map[string]string{"size": "1,2"}}},
			wantErr: "cannot mount tmpfs file system at /tmp: the option size=1,2 must not contain a comma"},
		{mounts: []Mount{root, {Target: "/usr/bin", Deny: true}, {Source: "usr/bin", Target: "/bin", Link: true}}},
		{mounts: []Mount{{Source: "usr/bin", Target: "/bin", Link: true}}},
		{mounts: []Mount{{Target: "/usr/bin", Deny: true}},
			wantErr: "cannot mount nothing at /usr/bin: this requires a new root directory"},
		{mounts: []Mount{root, {Source: "/a", Target: "/b", Link: true, Deny: true}},
			wantErr: "cannot mount nothing at /b: the fields contradict each other"},
		{mounts: []Mount{{Source: "/a", Target: "/", Link: true}},
			wantErr: "cannot mount a link to /a at /: the fields contradict each other"},
		{mounts: []Mount{root, {Source: "/a", Target: "/b", Type: "tmpfs", Link: true}},
			wantErr: "cannot mount a link to /a at /b: the fields contradict each other"},
	} {
		err := validateMounts(test.mounts)
		if (err == nil) != (test.wantErr == "") || err != nil && err.Error() != test.wantErr {
			t.Errorf("%v: got the error %v, want %q", test.mounts, err, test.wantErr)
		}
	}
}

func TestEncodeMounts(t *testing.T) {
	want := []Mount{
		{Source: "/a\xff", Target: "/b\xfe", Options: map[string]string{}},
		{Type: "tmpfs", Target: "/tmp", Flags: unix.MS_NOSUID, Options: map[string]string{"size": "1m", "ro": "", "x": "\xff"}},
		{Source: "/a", Target: "/b", Options: map[string]string{}, SkipMissing: true, Original: true},
		{Source: "a", Target: "/b", Options: map[string]string{}, Link: true},
		{Target: "/b", Options: map[string]string{}, Deny: true},
	}
	content, err := json.Marshal(encodeMounts(want))
	if err != nil {
		t.Fatal(err)
	}
	var instructions []mountInstruction
	if err := json.Unmarshal(content, &instructions); err != nil {
		t.Fatal(err)
	}
	if got := decodeMounts(instructions); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestCreateTarget(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077)) // The permissions must not depend on it.
	directory := t.TempDir()
	create := func(path string, isDirectory bool) error {
		file, err := createTarget(path, isDirectory)
		if err != nil {
			return err
		}
		defer file.Close()
		if resolved, err := filepath.EvalSymlinks(path); err != nil {
			t.Error(err)
		} else if opened, err := os.Readlink(descriptorPath(file)); err != nil || opened != resolved {
			t.Errorf("got the file %s (%v), want %s", opened, err, resolved)
		}
		return nil
	}
	path := filepath.Join(directory, "a/b/file")
	for range 2 {
		if err := create(path, false); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			t.Errorf("got %v (%v), want a file", info, err)
		}
		if err := create(filepath.Join(directory, "a/c/d"), true); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"a", "a/b", "a/c", "a/c/d"} {
			if info, err := os.Lstat(filepath.Join(directory, name)); err != nil || info.Mode() != fs.ModeDir|0o755 {
				t.Errorf("%s: got %v (%v), want a directory with the mode 0755", name, info, err)
			}
		}
	}
	if err := create(filepath.Join(path, "below"), true); !errors.Is(err, unix.ENOTDIR) {
		t.Errorf("got the error %v for a directory in a file", err)
	}
	unreadable := filepath.Join(directory, "unreadable")
	if err := os.WriteFile(unreadable, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := create(unreadable, false); err != nil {
		t.Errorf("a file that exists, but is not readable, cannot be used: %v", err)
	}
	// Where a link leads to can also be missing.
	for link, text := range map[string]string{"relative": "a/new1", "absolute": directory + "/a/new2", "above": "a/../a/./new3/x"} {
		if err := os.Symlink(text, filepath.Join(directory, link)); err != nil {
			t.Fatal(err)
		}
		if err := create(filepath.Join(directory, link, "file"), false); err != nil {
			t.Errorf("%s: %v", link, err)
		}
	}
	for _, name := range []string{"new1/file", "new2/file", "new3/x/file"} {
		if _, err := os.Lstat(filepath.Join(directory, "a", name)); err != nil {
			t.Error(err)
		}
	}
}

func TestCreateLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a/b/link")
	if err := createLink("../c", path); err != nil {
		t.Fatal(err)
	}
	if text, err := os.Readlink(path); err != nil || text != "../c" {
		t.Errorf("the link leads to %q (%v)", text, err)
	}
	if err := createLink("../d", path); !errors.Is(err, fs.ErrExist) {
		t.Errorf("got the error %v for a link that already exists", err)
	}
}

// TestOpenTarget uses the links that a program can have prepared in a directory of the host.
func TestOpenTarget(t *testing.T) {
	directory, host := t.TempDir(), t.TempDir()
	secret, err := os.Open(host)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Close()
	for link, text := range map[string]string{
		"descriptor": descriptorPath(secret), "indirect": "descriptor", "root": "/proc/self/root", "cwd": "/proc/thread-self/cwd",
		"loop1": "loop2", "loop2": "loop1", "missing": "nowhere",
	} {
		if err := os.Symlink(text, filepath.Join(directory, link)); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]error{
		"descriptor": unix.ELOOP, "descriptor/new": unix.ELOOP, "indirect/new": unix.ELOOP, "root/tmp": unix.ELOOP, "cwd": unix.ELOOP,
		"loop1": unix.ELOOP, "missing": unix.ENOENT, "missing/new": unix.ENOENT, "nothing": unix.ENOENT,
	} {
		file, err := openTarget(filepath.Join(directory, name), nil)
		if err == nil {
			file.Close()
		}
		if !errors.Is(err, want) || !strings.HasPrefix(fmt.Sprint(err), "open "+filepath.Join(directory, name)+": ") {
			t.Errorf("%s: got the error %v, want %v", name, err, want)
		}
		if want == unix.ELOOP {
			if file, err := createTarget(filepath.Join(directory, name), true); !errors.Is(err, want) {
				file.Close()
				t.Errorf("%s: got the error %v when creating it, want %v", name, err, want)
			}
		}
	}
	if entries, err := os.ReadDir(host); err != nil || len(entries) > 0 {
		t.Errorf("something was created outside: %v (%v)", entries, err)
	}
	// The file systems in /proc itself are no problem.
	namespaces := fmt.Sprintf("/proc/%d/ns", os.Getpid())
	file, err := openTarget("/proc/.."+namespaces, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if path, err := os.Readlink(descriptorPath(file)); err != nil || path != namespaces {
		t.Errorf("got %s (%v), want %s", path, err, namespaces)
	}
}

func TestMissingSource(t *testing.T) {
	m, err := newMounter([]Mount{{Source: "/", Target: "/a"}, {Source: "/nonexistent", Target: "/b", Original: true}, {Type: "tmpfs", Target: "/c"}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	if err := m.open(false); err != nil {
		t.Error(err)
	}
	err = m.open(true)
	if want := "cannot mount /nonexistent at /b: open /nonexistent: no such file or directory"; !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
		t.Errorf("got the error %v, want %q", err, want)
	}
	if m.sources[0] == nil || m.sources[1] != nil || m.sources[2] != nil {
		t.Errorf("got the sources %v, want only the first one", m.sources)
	}
}
