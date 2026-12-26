package tunnel

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/security"
)

func TestMayExecute(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	link := filepath.Join(directory, "link")
	if err := os.Symlink(shell, link); err != nil {
		t.Fatal(err)
	}
	const someone, group = 12345, 23456
	own := netns.User{UID: os.Getuid(), GID: os.Getgid()}
	member := netns.User{UID: someone, GID: group, Groups: []int{1, os.Getgid()}}
	for path := range map[string]bool{shell: true, link: true} {
		for _, user := range []netns.User{own, member, {UID: someone, GID: group}} {
			if !mayExecute(path, user) {
				t.Errorf("%+v cannot execute %s", user, path)
			}
		}
	}
	if mayExecute("/nonexistent/program", member) {
		t.Error("a program that does not exist can be executed")
	}

	// By default, only the owner has access to the directory.
	if err := os.Chmod(filepath.Dir(directory), 0o755); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(directory, "program")
	if err := os.WriteFile(program, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		directory, program        os.FileMode
		own, member, others, root bool
	}{
		{0o755, 0o755, true, true, true, true},
		{0o755, 0o700, true, false, false, true},
		{0o755, 0o010, false, true, false, true},
		{0o755, 0o001, false, false, true, true},
		{0o700, 0o755, true, false, false, true},
		{0o710, 0o755, true, true, false, true},
		{0o711, 0o711, true, true, true, true},
	} {
		if err := os.Chmod(directory, test.directory); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(program, test.program); err != nil {
			t.Fatal(err)
		}
		for _, check := range []struct {
			user netns.User
			want bool
		}{
			{own, test.own}, {netns.User{UID: someone, GID: os.Getgid()}, test.member}, {member, test.member},
			{netns.User{UID: someone, GID: group}, test.others}, {netns.User{}, test.root},
		} {
			// The directory for temporary files can be private as well. root has access to everything.
			want := check.want && mayExecute(filepath.Dir(filepath.Dir(directory)), check.user) || check.user.UID == 0
			if got := mayExecute(program, check.user); got != want {
				t.Errorf("%v in %v: got %t for %+v, want %t", test.program, test.directory, got, check.user, want)
			}
		}
	}
}

func TestNobody(t *testing.T) {
	t.Setenv("PATH", "/some/path")
	t.Setenv("HOME", "/root")
	t.Setenv("USER", "root")
	t.Setenv("ROOT_TOKEN", "secret")
	t.Setenv("LD_LIBRARY_PATH", "")
	t.Setenv("TZ", "UTC")
	os.Unsetenv("LD_LIBRARY_PATH")
	want := []string{"HOME=/nonexistent", "PATH=/some/path", "TZ=UTC", "USER=nobody", "LOGNAME=nobody"}
	got := nobody()
	if !slices.Equal(got.env, want) {
		t.Errorf("got the environment %q, want %q", got.env, want)
	}
	if user := security.LeastPrivilegedUser(); got.user.UID != user.UID || got.user.GID != user.GID || len(got.user.Groups) > 0 {
		t.Errorf("got the user %+v, want %+v", got.user, user)
	}
}

func TestSetVariables(t *testing.T) {
	env := []string{"A=1", "AB=2", "A=3", "B=4"}
	got := setVariables(env, "A=new", "C=x=y")
	if want := []string{"AB=2", "B=4", "A=new", "C=x=y"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if want := []string{"A=1", "AB=2", "A=3", "B=4"}; !slices.Equal(env, want) {
		t.Errorf("the original environment has changed: %q", env)
	}
}

func TestAccount(t *testing.T) {
	t.Setenv("HOME", "/home/jane")
	t.Setenv("USER", "jane")
	t.Setenv("OTHER", "value")
	c := Config{User: security.User{UID: 1000, GID: 1001}}
	if a := c.currentAccount(); a.user == nil || a.user.UID != 1000 || a.user.GID != 1001 || !slices.Equal(a.env, os.Environ()) {
		t.Errorf("got %+v for a user without root privileges", a)
	}
	c.Root = true
	if a := c.currentAccount(); a.user != nil || !slices.Equal(a.env, os.Environ()) {
		t.Errorf("got %+v for root", a)
	}
	a, err := accountOf("root")
	if err != nil {
		t.Fatal(err)
	}
	if a.user.UID != 0 || a.user.GID != 0 || !slices.Contains(a.user.Groups, 0) {
		t.Errorf("got the user %+v", a.user)
	}
	for _, variable := range []string{"HOME=/root", "USER=root", "LOGNAME=root", "OTHER=value"} {
		if !slices.Contains(a.env, variable) {
			t.Errorf("%s is missing in %q", variable, a.env)
		}
	}
	if slices.Contains(a.env, "HOME=/home/jane") || slices.Contains(a.env, "USER=jane") {
		t.Errorf("got the environment %q", a.env)
	}
	if a, err := accountOf("no such user"); err == nil {
		t.Errorf("got %+v for a user who does not exist", a)
	}
}

func TestWorkingDirectory(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(directory)
	someone := account{user: &netns.User{UID: 12345, GID: 12345}}
	for _, test := range []struct {
		name    string
		root    bool
		account account
		want    string
	}{
		{"user", false, someone, directory}, // This is always the user who has started the session.
		{"root", true, account{}, directory},
		{"another user", true, someone, "/"},
	} {
		if got := (Config{Root: test.root}).workingDirectory(test.account); got != test.want {
			t.Errorf("%s: got %s, want %s", test.name, got, test.want)
		}
	}
}
