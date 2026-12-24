package security

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"testing"
)

func TestIsSetuid(t *testing.T) {
	for _, test := range []struct {
		name  string
		owner uint32
		mode  fs.FileMode
		want  bool
	}{
		{"normal program", 0, 0o755, false},
		{"set-user-ID root", 0, 0o755 | fs.ModeSetuid, true},
		{"set-user-ID root for a group", 0, 0o750 | fs.ModeSetuid, true},
		{"set-user-ID other user", 1000, 0o755 | fs.ModeSetuid, false},
		{"set-group-ID", 0, 0o755 | fs.ModeSetgid, false},
		{"sticky", 0, 0o755 | fs.ModeSticky, false},
	} {
		if got := isSetuidRoot(test.owner, test.mode); got != test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
	// This covers the lookup of the permissions. integration.TestSetuid runs a program that has the bit.
	if got, err := IsSetuid(); err != nil || got {
		t.Errorf("got (%v, %v) for the test itself, want false", got, err)
	}
}

func TestRealUser(t *testing.T) {
	sudo := map[string]string{"SUDO_UID": "1000", "SUDO_GID": "1001"}
	for name, test := range map[string]struct {
		uid, gid    int
		environment map[string]string
		want        User
		wantErr     string
	}{
		"root":                 {0, 0, nil, User{0, 0}, ""},
		"sudo":                 {0, 0, sudo, User{1000, 1001}, ""},
		"sudo by root":         {0, 0, map[string]string{"SUDO_UID": "0", "SUDO_GID": "0"}, User{0, 0}, ""},
		"sudo with group":      {0, 27, sudo, User{1000, 27}, ""},
		"user":                 {1002, 1003, nil, User{1002, 1003}, ""},
		"user with variables":  {1002, 1003, sudo, User{1002, 1003}, ""},
		"user with wrong ones": {1002, 1003, map[string]string{"SUDO_UID": "x", "SUDO_GID": ""}, User{1002, 1003}, ""},
		"only user ID":         {0, 0, map[string]string{"SUDO_UID": "1000"}, User{1000, 0}, ""},
		"no number": {0, 0, map[string]string{"SUDO_UID": "jane"}, User{},
			`the environment variable SUDO_UID must contain an ID, not "jane"`},
		"empty": {0, 0, map[string]string{"SUDO_GID": ""}, User{},
			`the environment variable SUDO_GID must contain an ID, not ""`},
		"negative": {0, 0, map[string]string{"SUDO_UID": "-1"}, User{},
			`the environment variable SUDO_UID must contain an ID, not "-1"`},
		"no ID": {0, 0, map[string]string{"SUDO_UID": "4294967295"}, User{}, // This number means "unchanged".
			`the environment variable SUDO_UID must contain an ID, not "4294967295"`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := realUser(test.uid, test.gid, func(name string) (string, bool) {
				value, ok := test.environment[name]
				return value, ok
			})
			message := ""
			if err != nil {
				message = err.Error()
			}
			if got != test.want || message != test.wantErr {
				t.Errorf("got (%+v, %q), want (%+v, %q)", got, message, test.want, test.wantErr)
			}
		})
	}
	if strconv.IntSize == 64 {
		const largest = "4294967294"
		got, err := realUser(0, 0, func(string) (string, bool) { return largest, true })
		if err != nil || strconv.Itoa(got.UID) != largest || strconv.Itoa(got.GID) != largest {
			t.Errorf("got (%+v, %v), want the ID %s", got, err, largest)
		}
	}
	if os.Getuid() != 0 {
		want := User{UID: os.Getuid(), GID: os.Getgid()}
		if got, err := RealUser(); err != nil || got != want {
			t.Errorf("got (%+v, %v) for the test itself, want %+v", got, err, want)
		}
	}
}

func TestLeastPrivilegedUser(t *testing.T) {
	for name, test := range map[string]struct {
		entry *user.User
		want  User
	}{
		"found":   {&user.User{Uid: "65534", Gid: "65533"}, User{65534, 65533}},
		"missing": {nil, User{65535, 65535}},
		"invalid": {&user.User{Uid: "nobody"}, User{65535, 65535}},
	} {
		got := leastPrivilegedUser(func(name string) (*user.User, error) {
			if test.entry == nil || name != "nobody" {
				return nil, errors.New("no such user")
			}
			return test.entry, nil
		})
		if got != test.want {
			t.Errorf("%s: got %+v, want %+v", name, got, test.want)
		}
	}
	if got := LeastPrivilegedUser(); got.UID == 0 || got.GID == 0 {
		t.Errorf("got the privileged user %+v", got)
	}
}
