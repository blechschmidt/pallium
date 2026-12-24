package sysutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestSysctl(t *testing.T) {
	defer func(original string) { sysctlDirectory = original }(sysctlDirectory)
	sysctlDirectory = t.TempDir()
	const name = "net/ipv6/conf/eth0.5/accept_dad"
	path := filepath.Join(sysctlDirectory, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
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

func TestDotted(t *testing.T) {
	if got, want := dotted("net/ipv6/conf/eth0.5/accept_dad"), "net.ipv6.conf.eth0/5.accept_dad"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
