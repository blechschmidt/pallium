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
	tester := lookupTester(t)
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
			for _, args := range [][]string{nil, {"internal", "init"}} {
				cmd := exec.CommandContext(t.Context(), program, args...)
				cmd.Dir = "/"
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: test.user}
				out, err := cmd.CombinedOutput()
				t.Logf("%q: %s(%v)", args, out, err)
				if refused := strings.Contains(string(out), "set-user-ID"); refused != test.refused {
					t.Errorf("%q: refused because of the bit: %v, want %v", args, refused, test.refused)
				}
				if status := cmd.ProcessState.ExitCode(); test.refused && status != 1 {
					t.Errorf("%q: exit status = %d, want 1", args, status)
				}
			}
		})
	}
}

// TestInternalCommands checks that the program has the hidden commands with which it starts itself, and that nothing
// happens if a user calls them.
func TestInternalCommands(t *testing.T) {
	for command, want := range map[string]string{
		"init":    "Error: this command is for the internal use of pallium\n",
		"unknown": "Error: unknown internal command: [\"unknown\"]\n",
	} {
		out, err := exec.CommandContext(t.Context(), "pallium", "internal", command).CombinedOutput()
		if err == nil || string(out) != want {
			t.Errorf("%s: got %q (%v), want %q", command, out, err, want)
		}
	}
}

// testerAccount returns the unprivileged user of the virtual machine.
func testerAccount(t *testing.T) *user.User {
	t.Helper()
	account, err := user.Lookup("tester")
	if err != nil {
		t.Fatal(err)
	}
	return account
}

// lookupTester returns the IDs of the unprivileged user.
func lookupTester(t *testing.T) *syscall.Credential {
	t.Helper()
	account := testerAccount(t)
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
}

// sharedDir returns a temporary directory that all users can access, in contrast to that of t.TempDir.
func sharedDir(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(filepath.Dir(directory), 0o755); err != nil {
		t.Fatal(err)
	}
	return directory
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

	target, err := os.Create(filepath.Join(sharedDir(t), name))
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
