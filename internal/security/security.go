// Package security determines the privileges that pallium runs with and the user on whose behalf it runs.
package security

import (
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// unknownNobody is used as the user and group ID of nobody if the system does not have such a user.
const unknownNobody = 0xffff

// User identifies a user and their primary group.
type User struct {
	UID int
	GID int
}

// IsRoot says whether pallium has root privileges, for example because it was started with sudo.
//
// In a user namespace, the result is true without such privileges. Processes that enter one must therefore get the
// answer from the process that created it.
func IsRoot() bool {
	return os.Getuid() == 0
}

// IsSetuid says whether the executable of pallium has the set-user-ID bit of root, or gives pallium the privileges of
// another user in a similar way. pallium must not run in that case, because it would run any command as root for
// everybody.
func IsSetuid() (bool, error) {
	if os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return true, nil
	}
	// The link points to the running program even if another file has taken its place.
	info, err := os.Stat("/proc/self/exe")
	if err != nil {
		return false, fmt.Errorf("cannot determine the permissions of the pallium executable: %w", err)
	}
	return isSetuidRoot(info.Sys().(*syscall.Stat_t).Uid, info.Mode()), nil
}

// isSetuidRoot says whether a program with the given owner and permissions runs with root privileges.
func isSetuidRoot(owner uint32, mode fs.FileMode) bool {
	return owner == 0 && mode&fs.ModeSetuid != 0
}

// RealUser returns the user on whose behalf pallium runs. Under sudo, this is the user who called sudo.
func RealUser() (User, error) {
	return realUser(os.Getuid(), os.Getgid(), os.LookupEnv)
}

func realUser(uid, gid int, lookupEnv func(string) (string, bool)) (User, error) {
	result := User{UID: uid, GID: gid}
	for _, id := range []struct {
		value    *int
		variable string
	}{
		{&result.UID, "SUDO_UID"},
		{&result.GID, "SUDO_GID"},
	} {
		text, ok := lookupEnv(id.variable)
		if !ok || *id.value != 0 { // Without root privileges, the variables do not come from sudo.
			continue
		}
		number, err := strconv.Atoi(text)
		if err != nil || number < 0 || int64(number) >= math.MaxUint32 {
			return User{}, fmt.Errorf("the environment variable %s must contain an ID, not %q", id.variable, text)
		}
		*id.value = number
	}
	return result, nil
}

// LeastPrivilegedUser returns the user nobody, who runs programs that do not need any privileges.
func LeastPrivilegedUser() User {
	return leastPrivilegedUser(user.Lookup)
}

func leastPrivilegedUser(lookup func(string) (*user.User, error)) User {
	if entry, err := lookup("nobody"); err == nil {
		uid, uidErr := strconv.Atoi(entry.Uid)
		gid, gidErr := strconv.Atoi(entry.Gid)
		if uidErr == nil && gidErr == nil {
			return User{UID: uid, GID: gid}
		}
	}
	return User{UID: unknownNobody, GID: unknownNobody}
}
