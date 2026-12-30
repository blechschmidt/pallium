package sysutil

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// replaceSysctls replaces all kernel parameters by those with the given values until the end of the test.
func replaceSysctls(t *testing.T, values map[string]string) {
	t.Helper()
	original := sysctlDirectory
	t.Cleanup(func() { sysctlDirectory = original })
	sysctlDirectory = t.TempDir()
	for name, value := range values {
		path := filepath.Join(sysctlDirectory, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSysctl(t *testing.T) {
	const name = "net/ipv6/conf/eth0.5/accept_dad"
	replaceSysctls(t, map[string]string{name: "1"})
	if value, err := ReadSysctl(name); err != nil || value != "1" {
		t.Errorf("got (%q, %v), want 1", value, err)
	}
	if err := WriteSysctl(name, "0"); err != nil {
		t.Error(err)
	}
	if value, err := ReadSysctl(name); err != nil || value != "0" {
		t.Errorf("got (%q, %v) after the change, want 0", value, err)
	}

	missing := filepath.Join(sysctlDirectory, "net/missing")
	_, err := ReadSysctl("net/missing")
	want := "cannot read the kernel parameter net.missing: open " + missing + ": no such file or directory"
	if !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
		t.Errorf("got the error %q, want %q", err, want)
	}
	err = WriteSysctl("net/missing", "1")
	want = `cannot set the kernel parameter net.missing to "1": open ` + missing + ": no such file or directory"
	if !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
		t.Errorf("got the error %q, want %q", err, want)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("WriteSysctl has created a file: %v", err)
	}
}

func TestReadSysctls(t *testing.T) {
	want := map[string]string{"net/ipv4/conf/all/forwarding": "0", "net/ipv4/conf/eth0.5/forwarding": "1"}
	all := map[string]string{"net/ipv4/conf/all/rp_filter": "2", "net/ipv6/conf/all/forwarding": "3", "net/ipv4/conf/gone/other": "4"}
	maps.Copy(all, want)
	replaceSysctls(t, all)
	// A link to nothing is like a parameter that disappears after the search.
	if err := os.Symlink("missing", filepath.Join(sysctlDirectory, "net/ipv4/conf/gone/forwarding")); err != nil {
		t.Fatal(err)
	}
	const pattern = "net/ipv4/conf/*/forwarding"
	if got, err := ReadSysctls(pattern); err != nil || !maps.Equal(got, want) {
		t.Errorf("got (%v, %v), want %v", got, err, want)
	}
	if got, err := ReadSysctls("net/missing/*"); err != nil || len(got) != 0 {
		t.Errorf("got (%v, %v) for a missing directory", got, err)
	}

	unreadable := filepath.Join(sysctlDirectory, "net/ipv4/conf/all/forwarding")
	if err := errors.Join(os.Remove(unreadable), os.Mkdir(unreadable, 0o755)); err != nil {
		t.Fatal(err)
	}
	message := "cannot read the kernel parameter net.ipv4.conf.all.forwarding: read " + unreadable + ": is a directory"
	if got, err := ReadSysctls(pattern); err == nil || err.Error() != message {
		t.Errorf("got (%v, %v), want the error %q", got, err, message)
	}
}

func TestDotted(t *testing.T) {
	if got, want := dotted("net/ipv6/conf/eth0.5/accept_dad"), "net.ipv6.conf.eth0/5.accept_dad"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
