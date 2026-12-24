package sysutil

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExplainStartError(t *testing.T) {
	defer func(original string) { sysctlDirectory = original }(sysctlDirectory)
	allowed := map[string]string{
		"kernel/unprivileged_userns_clone": "1", "kernel/apparmor_restrict_unprivileged_userns": "0",
	}
	const flags = unix.CLONE_NEWUSER | unix.CLONE_NEWNET
	failure := fmt.Errorf("fork/exec pallium: %w", unix.EPERM)
	for _, test := range []struct {
		name     string
		err      error
		flags    uintptr
		settings map[string]string // different from allowed
		want     string            // part of the explanation; empty if there is none
	}{
		{name: "Debian", err: failure, flags: flags, settings: map[string]string{"kernel/unprivileged_userns_clone": "0"},
			want: ". The kernel parameter kernel.unprivileged_userns_clone=0 restricts namespaces without root privileges. " +
				"As root, set it to 1, or run pallium as root"},
		{name: "Ubuntu", err: fmt.Errorf("fork/exec pallium: %w", unix.EACCES), flags: flags,
			settings: map[string]string{"kernel/apparmor_restrict_unprivileged_userns": "1"},
			want:     "kernel.apparmor_restrict_unprivileged_userns=1 "},
		{name: "limit", err: fmt.Errorf("fork/exec pallium: %w", unix.ENOSPC), flags: flags, want: "user.max_user_namespaces, "},
		{name: "limit for root", err: fmt.Errorf("fork/exec pallium: %w", unix.ENOSPC), flags: unix.CLONE_NEWNET, want: "user.max_net_namespaces "},
		{name: "container", err: failure, flags: unix.CLONE_NEWNET, want: "CAP_SYS_ADMIN"},
		{name: "other reason", err: failure, flags: flags},
		{name: "other error", err: unix.ENOMEM, flags: flags, settings: map[string]string{"kernel/unprivileged_userns_clone": "0"}},
		{name: "no namespaces", err: failure, settings: map[string]string{"kernel/unprivileged_userns_clone": "0"}},
		{name: "no error", flags: flags, settings: map[string]string{"kernel/unprivileged_userns_clone": "0"}},
	} {
		sysctlDirectory = t.TempDir()
		for name, value := range allowed {
			if different, ok := test.settings[name]; ok {
				value = different
			}
			path := filepath.Join(sysctlDirectory, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(value+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got := ExplainStartError(&exec.Cmd{SysProcAttr: &syscall.SysProcAttr{Cloneflags: test.flags}}, test.err)
		if test.want == "" {
			if got != test.err {
				t.Errorf("%s: got %q, want the unchanged error", test.name, got)
			}
			continue
		}
		if !errors.Is(got, test.err) || !strings.HasPrefix(got.Error(), test.err.Error()) || !strings.Contains(got.Error(), test.want) {
			t.Errorf("%s: got %q, want an explanation with %q", test.name, got, test.want)
		}
	}
	sysctlDirectory = t.TempDir()
	if got := ExplainStartError(&exec.Cmd{SysProcAttr: &syscall.SysProcAttr{Cloneflags: flags}}, failure); got != failure {
		t.Errorf("without the parameters: got %q, want the unchanged error", got)
	}
	if got := ExplainStartError(new(exec.Cmd), failure); got != failure {
		t.Errorf("without attributes: got %q, want the unchanged error", got)
	}
}
