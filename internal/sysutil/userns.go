package sysutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/security"
)

// userNamespaceSettings are the kernel parameters that can keep users from using namespaces without root privileges.
// Not all of them exist on every system.
var userNamespaceSettings = []struct {
	name, value, advice string
}{
	{"kernel/unprivileged_userns_clone", "0", "set it to 1"},
	{"kernel/apparmor_restrict_unprivileged_userns", "1", "install the AppArmor profile that is part of the installation " +
		"instructions of pallium, or set the parameter to 0"},
}

// ExplainStartError adds the probable reason and a solution to the error of cmd.Start if the process should have got new
// namespaces. It does not change other errors.
func ExplainStartError(cmd *exec.Cmd, err error) error {
	if err == nil || cmd.SysProcAttr == nil || cmd.SysProcAttr.Cloneflags == 0 {
		return err
	}
	switch {
	case errors.Is(err, unix.ENOSPC):
		// The current values are not part of the message, because a process in a user namespace cannot read those of the
		// system, which apply to it as well.
		return fmt.Errorf("%w. The kernel parameters user.max_user_namespaces, user.max_net_namespaces and similar ones limit "+
			"the number of namespaces. As root, set them to a higher number, for example 10000", err)
	case !errors.Is(err, fs.ErrPermission):
		return err
	case cmd.SysProcAttr.Cloneflags&unix.CLONE_NEWUSER == 0:
		return fmt.Errorf("%w. This requires the capability CAP_SYS_ADMIN, which root does not have in most containers", err)
	}
	for _, setting := range userNamespaceSettings {
		if value, readErr := ReadSysctl(setting.name); readErr == nil && value == setting.value {
			return fmt.Errorf("%w. The kernel parameter %s=%s restricts namespaces without root privileges. As root, %s, "+
				"or run pallium as root", err, dotted(setting.name), value, setting.advice)
		}
	}
	return err
}

// MapUser makes a process start in a new user namespace in which only a single user and a single group exist. Both
// arguments refer to the same user: inside is their identity in the new namespace, and outside that in the current one.
func MapUser(attributes *syscall.SysProcAttr, inside, outside security.User) {
	attributes.Cloneflags |= unix.CLONE_NEWUSER
	attributes.UidMappings = []syscall.SysProcIDMap{{ContainerID: inside.UID, HostID: outside.UID, Size: 1}}
	attributes.GidMappings = []syscall.SysProcIDMap{{ContainerID: inside.GID, HostID: outside.GID, Size: 1}}
	attributes.GidMappingsEnableSetgroups = false // Without this, only root can map a group.
}
