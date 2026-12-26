package netns

import (
	"encoding/json"
	"errors"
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
	} {
		err := validateMounts(test.mounts)
		if (err == nil) != (test.wantErr == "") || err != nil && err.Error() != test.wantErr {
			t.Errorf("%v: got the error %v, want %q", test.mounts, err, test.wantErr)
		}
	}
}

func TestEscapeOverlayPath(t *testing.T) {
	if got, want := escapeOverlayPath(`/a,b\c/d=e:f`), `/a\,b\\c/d=e:f`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestEncodeMounts(t *testing.T) {
	want := []Mount{
		{Source: "/a\xff", Target: "/b\xfe", Options: map[string]string{}},
		{Type: "tmpfs", Target: "/tmp", Flags: unix.MS_NOSUID, Options: map[string]string{"size": "1m", "ro": "", "x": "\xff"}},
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

func TestReplaceFile(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077)) // The permissions must not depend on it.
	directory := t.TempDir()
	host := filepath.Join(directory, "host")
	if err := os.WriteFile(host, []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(host, link); err != nil {
		t.Fatal(err)
	}
	for i, path := range []string{host + "2", link, link, filepath.Join(directory, "new/directory/file")} {
		mode := []fs.FileMode{0o644, 0o600}[i%2]
		if err := replaceFile(path, File{Content: []byte("new"), Mode: mode}); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != mode {
			t.Errorf("%s has the mode %v, want %v", path, info.Mode(), mode)
		}
		if content, err := os.ReadFile(path); err != nil || string(content) != "new" {
			t.Errorf("%s contains %q (%v)", path, content, err)
		}
	}
	if content, err := os.ReadFile(host); err != nil || string(content) != "host" {
		t.Errorf("the target of the link has changed: %q (%v)", content, err)
	}

	// Nothing remains after an error.
	busy := filepath.Join(directory, "busy")
	if err := os.MkdirAll(filepath.Join(busy, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(busy, File{}); err == nil || !strings.HasPrefix(err.Error(), "cannot replace "+busy+": ") {
		t.Errorf("got the error %v when replacing a directory", err)
	}
	if files, err := filepath.Glob(filepath.Join(directory, ".*")); err != nil || files != nil {
		t.Errorf("temporary files remain: %q (%v)", files, err)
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

func TestCreateTarget(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "a/b/file")
	for range 2 {
		if err := createTarget(path, false); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			t.Errorf("got %v (%v), want a file", info, err)
		}
		if err := createTarget(filepath.Join(directory, "a/c/d"), true); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Lstat(filepath.Join(directory, "a/c/d")); err != nil || !info.IsDir() {
			t.Errorf("got %v (%v), want a directory", info, err)
		}
	}
	if err := createTarget(filepath.Join(path, "below"), true); !errors.Is(err, unix.ENOTDIR) {
		t.Errorf("got the error %v for a directory in a file", err)
	}
	unreadable := filepath.Join(directory, "unreadable")
	if err := os.WriteFile(unreadable, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := createTarget(unreadable, false); err != nil {
		t.Errorf("a file that exists, but is not readable, cannot be used: %v", err)
	}
}

func TestPerformMountsErrors(t *testing.T) {
	// The function must not be called if a source is missing, because it hides other sources.
	err := performMounts([]Mount{{Source: "/nonexistent", Target: "/tmp"}}, func() error {
		t.Error("the function was called")
		return nil
	})
	if want := "cannot mount /nonexistent at /tmp: open /nonexistent: no such file or directory"; !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
		t.Errorf("got the error %v, want %q", err, want)
	}
	failure := errors.New("failure")
	if err := performMounts(nil, func() error { return failure }); err != failure {
		t.Errorf("got the error %v, want that of the function", err)
	}
}
