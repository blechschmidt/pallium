package netns

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// Overlay makes files appear in a directory, for all processes in the mount namespace of the current one. The namespace must be a
// new one. The paths of the files are relative to the directory. The directory itself does not change: whatever processes create or
// change in it only exists in the namespace. The last argument says whether the current process is root only in a user namespace.
func Overlay(directory string, files map[string]File, userNamespace bool) error {
	if err := overlay(directory, files, userNamespace); err != nil {
		return explainOverlay(directory, err)
	}
	return nil
}

// explainOverlay adds the usual reasons to an error, because the kernel says "invalid argument" in both cases.
func explainOverlay(directory string, err error) error {
	return fmt.Errorf("cannot create an overlay for %s (without root privileges, this requires Linux 5.11 or later, and nothing may be "+
		"mounted below the directory): %w", directory, err)
}

func overlay(directory string, files map[string]File, userNamespace bool) (err error) {
	original, err := os.OpenFile(directory, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer original.Close()
	// The host must not see any of the following mounts.
	if err := mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		return err
	}
	// The overlay keeps this file system, which nobody has to find any more afterwards.
	if err := mount("tmpfs", stagingDirectory, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0700"); err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, os.NewSyscallError("umount", unix.Unmount(stagingDirectory, unix.MNT_DETACH)))
	}()
	upper := filepath.Join(stagingDirectory, upperName)
	if err := errors.Join(os.Mkdir(upper, 0o700), os.Mkdir(filepath.Join(stagingDirectory, workName), 0o700)); err != nil {
		return err
	}
	// The directory can be below the one that is covered at the moment.
	directory = sysutil.DescriptorPath(original)
	if err := createParents(upper, directory, ".", userNamespace); err != nil {
		return err
	}
	for name, file := range files {
		if err := createParents(upper, directory, filepath.Dir(name), userNamespace); err != nil {
			return err
		}
		path := filepath.Join(upper, name)
		if err := errors.Join(os.WriteFile(path, file.Content, 0o600), os.Chmod(path, file.Mode)); err != nil {
			return err
		}
	}
	return mountOverlay(directory, directory, stagingDirectory, userNamespace)
}

// createParents creates a directory in the upper layer of an overlay, together with its parents. Their owners and permissions hide
// those of the original directories, so they must be the same. The upper layer itself already exists.
func createParents(upper, original, name string, userNamespace bool) error {
	if name != "." {
		if err := createParents(upper, original, filepath.Dir(name), userNamespace); err != nil {
			return err
		}
		if err := os.Mkdir(filepath.Join(upper, name), createdMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	info, err := os.Stat(filepath.Join(original, name))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR) || err == nil && !info.IsDir() {
		return nil // There is no such directory yet.
	} else if err != nil {
		return err
	}
	path, owner := filepath.Join(upper, name), info.Sys().(*syscall.Stat_t)
	if err := os.Lchown(path, int(owner.Uid), int(owner.Gid)); err != nil && !userNamespace { // It does not know every user.
		return err
	}
	return os.Chmod(path, info.Mode())
}

// mountOverlay makes a directory appear at the target, but changes go to another directory, which must contain two empty ones for
// this purpose.
func mountOverlay(lower, target, changes string, userNamespace bool) error {
	options := "index=off,lowerdir=" + escapeOverlayPath(lower) +
		",upperdir=" + escapeOverlayPath(filepath.Join(changes, upperName)) +
		",workdir=" + escapeOverlayPath(filepath.Join(changes, workName))
	if userNamespace {
		// The kernel stores information in extended attributes, for example that a directory has been replaced. In a user
		// namespace, it can use only those of the user.
		err := mount("overlay", target, "overlay", 0, "userxattr,"+options)
		if !errors.Is(err, unix.EINVAL) {
			return err
		}
		// Some distributions allowed overlays in user namespaces before Linux 5.11 introduced the option.
	}
	return mount("overlay", target, "overlay", 0, options)
}
