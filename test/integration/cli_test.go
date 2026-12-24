package integration

import (
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestSetuid checks that pallium refuses to run if its executable has the set-user-ID bit of root.
func TestSetuid(t *testing.T) {
	if os.Getuid() != 0 {
		t.Fatal("this test requires root privileges")
	}
	account, err := user.Lookup("tester")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	tester := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}

	program := copyProgram(t, "pallium")
	for _, test := range []struct {
		name    string
		mode    os.FileMode
		user    *syscall.Credential // nil for root
		refused bool
	}{
		{"user without bit", 0o755, tester, false},
		{"user", 0o755 | os.ModeSetuid, tester, true},
		{"root", 0o755 | os.ModeSetuid, nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.Chmod(program, test.mode); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), program)
			cmd.Dir = "/"
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: test.user}
			out, err := cmd.CombinedOutput()
			t.Logf("%s(%v)", out, err)
			if refused := strings.Contains(string(out), "set-user-ID"); refused != test.refused {
				t.Errorf("refused because of the bit: %v, want %v", refused, test.refused)
			}
			if status := cmd.ProcessState.ExitCode(); test.refused && status != 1 {
				t.Errorf("exit status = %d, want 1", status)
			}
		})
	}
}

// copyProgram copies a program from the PATH into a directory that all users can access, and returns the new path.
func copyProgram(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	// The directory of t.TempDir belongs to root alone.
	directory, err := os.MkdirTemp("", "program-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	target, err := os.Create(filepath.Join(directory, name))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if _, err := io.Copy(target, source); err != nil {
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	return target.Name()
}
