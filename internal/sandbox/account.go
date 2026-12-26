package sandbox

import (
	"cmp"
	"fmt"
	"os"
	"os/user"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
)

const (
	passwdPath   = "/etc/passwd"
	groupPath    = "/etc/group"
	hostnamePath = "/etc/hostname"

	// homeParent contains the home directories of virtual users in the sandbox.
	homeParent = "/home"
	// defaultShell is used if the shell of a user is unknown.
	defaultShell = "/bin/sh"
)

// Account is the identity of the programs in the sandbox.
type Account struct {
	// User is the user who runs the programs, if this is another one than the user who has started the session. This is only
	// possible with root privileges.
	User *netns.User `json:"user,omitempty"`
	// Name is the name of the user, and Home their home directory, if they are not those of the user who has started the
	// session.
	Name string `json:"name,omitempty"`
	Home string `json:"home,omitempty"`

	// The following fields are for the description of a virtual user in /etc.

	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Shell string `json:"shell"`
}

// FindAccount determines the account for a sandbox. It has to be called by the user who starts the session.
func FindAccount(c config.Sandbox) (Account, error) {
	account := Account{UID: os.Getuid(), GID: os.Getgid()}
	if c.User != "" {
		entry, err := user.Lookup(c.User)
		if err != nil {
			return Account{}, fmt.Errorf("cannot find the user %q: %w", c.User, err)
		}
		if account.User, err = identityOf(entry); err != nil {
			return Account{}, fmt.Errorf("cannot determine the IDs of the user %q: %w", c.User, err)
		}
		account.UID, account.GID = account.User.UID, account.User.GID
		account.Name, account.Home = entry.Username, entry.HomeDir
	}
	passwd, _ := os.ReadFile(passwdPath) // Without it, there is another source for the shell.
	account.Shell = shellOf(account.UID, string(passwd), os.Getenv("SHELL"))
	if c.VirtualUser != nil {
		account.Name = c.VirtualUser.LoginName()
		account.Home = path.Join(homeParent, account.Name)
	}
	return account, nil
}

func identityOf(entry *user.User) (*netns.User, error) {
	groups, err := entry.GroupIds()
	if err != nil {
		return nil, err
	}
	var ids []int
	for _, text := range append([]string{entry.Uid, entry.Gid}, groups...) {
		id, err := strconv.Atoi(text)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return &netns.User{UID: ids[0], GID: ids[1], Groups: sortedCopy(ids[1:])}, nil
}

// shellOf returns the shell of a user from the content of /etc/passwd. If the user has no entry there, for example because a
// server stores all accounts, it returns the given alternative.
func shellOf(uid int, passwd, alternative string) string {
	for line := range strings.Lines(passwd) {
		const uidField, shellField = 2, 6
		fields := strings.Split(strings.TrimSuffix(line, "\n"), ":")
		if len(fields) > shellField && fields[uidField] == strconv.Itoa(uid) {
			return cmp.Or(fields[shellField], defaultShell)
		}
	}
	return cmp.Or(alternative, defaultShell)
}

// files returns the files that describe a virtual user to programs. Nobody else exists in the sandbox.
func (a Account) files(hostname string) map[string]netns.File {
	file := func(format string, args ...any) netns.File {
		return netns.File{Content: fmt.Appendf(nil, format, args...), Mode: 0o644}
	}
	return map[string]netns.File{
		passwdPath:   file("%s:x:%d:%d::%s:%s\n", a.Name, a.UID, a.GID, a.Home, a.Shell),
		groupPath:    file("%s:x:%d:\n", a.Name, a.GID),
		hostnamePath: file("%s\n", hostname),
	}
}

var (
	// homeVariables contain directories in the home directory of the user who has started the session. Without them, programs
	// use that of the account.
	homeVariables = []string{"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "PWD", "OLDPWD"}
	// sessionVariables lead to services to which another user has no access.
	sessionVariables = []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"}
)

// Environment returns the environment of a program, which is that of the user who has started the session, apart from
// variables that describe the user.
func (a Account) Environment(env []string) []string {
	if a.Name == "" {
		return env
	}
	set, foreign := map[string]string{"HOME": a.Home, "USER": a.Name, "LOGNAME": a.Name}, homeVariables
	if a.User != nil {
		set["SHELL"] = a.Shell
		foreign = slices.Concat(homeVariables, sessionVariables)
	}
	result := slices.DeleteFunc(slices.Clone(env), func(variable string) bool {
		name, _, _ := strings.Cut(variable, "=")
		_, isSet := set[name]
		return isSet || slices.Contains(foreign, name)
	})
	for _, name := range []string{"HOME", "USER", "LOGNAME", "SHELL"} {
		if value, ok := set[name]; ok {
			result = append(result, name+"="+value)
		}
	}
	return result
}
