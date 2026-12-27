package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/transfer"
)

const (
	// homeName is the name of the home directory in the directory of a virtual user.
	homeName = "home"
	// newHomeName is its name until it is complete.
	newHomeName = "home.new"
	// homeLockName is a file that is locked while the home directory is created.
	homeLockName = "lock"
	// homeMode keeps other users of the system out.
	homeMode fs.FileMode = 0o700
)

// prepareHome returns the home directory of a virtual user. If it does not exist, the function creates it with the content of
// the skeleton. If there is an owner, it belongs to this user instead of the current one, see [copySkeleton].
//
// Nobody ever sees an incomplete home directory. Otherwise, the rest of the skeleton would be missing forever if the user
// interrupted the first start.
func prepareHome(ctx context.Context, homes string, user config.VirtualUser, owner *netns.User) (_ string, err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("cannot prepare the home directory of the virtual user %q: %w", user.Name, err)
		}
	}()
	directory := filepath.Join(homes, user.Name)
	if err := os.MkdirAll(directory, homeMode); err != nil {
		return "", err
	}
	lock, err := sysutil.OpenLocked(ctx, filepath.Join(directory, homeLockName))
	if err != nil {
		return "", err
	}
	defer lock.Close()
	home := filepath.Join(directory, homeName)
	info, err := os.Stat(home)
	switch {
	case err == nil && !info.IsDir():
		return "", &fs.PathError{Op: "open", Path: home, Err: syscall.ENOTDIR}
	case err == nil:
		// Without this message, programs would only complain about missing permissions.
		if uid := int(info.Sys().(*syscall.Stat_t).Uid); owner != nil && uid != owner.UID {
			return "", fmt.Errorf("%s belongs to the user with the ID %d, and not to the one who runs the programs, with the ID %d",
				home, uid, owner.UID)
		}
		return home, nil
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
	}
	unfinished := filepath.Join(directory, newHomeName)
	if err := os.RemoveAll(unfinished); err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(unfinished))
		}
	}()
	if err := os.Mkdir(unfinished, homeMode); err != nil {
		return "", err
	}
	if owner != nil {
		if err := os.Chown(unfinished, owner.UID, owner.GID); err != nil {
			return "", err
		}
	}
	if err := copySkeleton(ctx, user, transfer.Location{Path: unfinished}, owner); err != nil {
		return "", err
	}
	return home, os.Rename(unfinished, home)
}

// copySkeleton copies the files that a new user gets to a home directory. If there is an owner, the function has only their
// permissions. Otherwise, it could copy files for this user that they must not read, because the skeleton can contain symbolic
// links to any other file, and can belong to the user.
func copySkeleton(ctx context.Context, user config.VirtualUser, home transfer.Location, owner *netns.User) error {
	if user.NoSkeleton {
		return nil
	}
	if _, err := os.Stat(user.Skeleton); errors.Is(err, fs.ErrNotExist) && user.Skeleton == config.DefaultSkeleton {
		return nil // Not every system has this directory.
	}
	directory, err := home.OpenDirectory() // The owner may have no access to the directories above it.
	if err != nil {
		return err
	}
	defer directory.Close()
	copyFiles := func() error {
		// Usually, root copies the default files for new users. On openSUSE, others cannot read all of them. They are not important,
		// and nobody has chosen this directory on purpose.
		isDefault := user.Skeleton == config.DefaultSkeleton
		return transfer.CopyContent(ctx, transfer.Location{Path: user.Skeleton}, directory, isDefault)
	}
	requirement := ""
	if owner == nil {
		err = copyFiles()
	} else {
		err = sysutil.WithAccessOf(owner.UID, owner.GID, owner.Groups, copyFiles)
		requirement = fmt.Sprintf(" for the user with the ID %d, who runs the programs", owner.UID)
	}
	if err != nil {
		return fmt.Errorf("cannot copy the skeleton%s. The property \"skeleton\" of the virtual user selects another directory, "+
			"and false creates an empty home directory: %w", requirement, err)
	}
	return nil
}
