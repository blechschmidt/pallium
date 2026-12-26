// Package security determines the privileges that pallium runs with and the user on whose behalf it runs.
package security

import (
	"fmt"
	"io/fs"
	"math"
	"math/rand/v2"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

const (
	// unknownNobody is used as the user and group ID of nobody if the system does not have such a user.
	unknownNobody = 0xffff

	// systemd gives IDs from this range to services for as long as they run. No user should have one of them permanently.
	firstTemporaryID = 61184
	lastTemporaryID  = 65519
)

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

// LeastPrivilegedUser returns the user nobody, who runs programs that do not need any privileges. Other programs of the
// system can run as this user as well, so the program must protect its secrets from them. See also TemporaryUser.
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

// TemporaryUser returns a user for a single program that does not need any privileges, but has secrets and does not protect
// them. Nothing else runs as this user. Otherwise, it could read the secrets, for example from the files of the program in
// /proc. The user has no name.
func TemporaryUser() User {
	running := runningUsers()
	return temporaryUser(rand.IntN(lastTemporaryID-firstTemporaryID+1), func(id int) bool {
		_, userErr := user.LookupId(strconv.Itoa(id))
		_, groupErr := user.LookupGroupId(strconv.Itoa(id))
		return running[id] || userErr == nil || groupErr == nil
	})
}

// runningUsers returns the IDs of all users who have a process.
func runningUsers() map[int]bool {
	result := make(map[int]bool)
	entries, err := os.ReadDir("/proc") // contains a directory for every process, which belongs to its user
	if err != nil {
		return result
	}
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil { // A process can end at any time.
			result[int(info.Sys().(*syscall.Stat_t).Uid)] = true
		}
	}
	return result
}

// temporaryUser returns the first user that is not used, starting with the given one of the range.
func temporaryUser(start int, isUsed func(id int) bool) User {
	const number = lastTemporaryID - firstTemporaryID + 1
	for i := range number {
		if id := firstTemporaryID + (start+i)%number; !isUsed(id) {
			return User{UID: id, GID: id}
		}
	}
	return LeastPrivilegedUser()
}
