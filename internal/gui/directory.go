package gui

import (
	"context"
	"io/fs"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// lockTimeout limits how long a session waits for another one that removes the directory. This only takes a moment, but every user of
// the computer can keep a lock on it.
const lockTimeout = 5 * time.Second

// keepDirectory makes sure that the directory for the sockets of X servers exists until the cleanup. Usually, the system has created
// it. Otherwise, a session does so, and the last one that uses it removes it. If this happened earlier, the kernel would also remove
// the mounts that the other sessions have there.
func keepDirectory(ctx context.Context, path string, root bool, cleanup *sysutil.Cleanup) error {
	ctx, cancel := context.WithTimeout(ctx, lockTimeout)
	defer cancel()
	for ctx.Err() == nil {
		isNew := makeDirectory(path, fs.ModeSticky|0o777) == nil
		directory, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		if err := sysutil.LockShared(ctx, directory); err != nil {
			directory.Close()
			return err
		}
		if !isAt(os.Stat, path, directory) { // Another session has removed it meanwhile.
			directory.Close()
			continue
		}
		cleanup.Add(func() error {
			defer directory.Close()
			// If the user is not root, their directory comes from a session as well, or from an X server that has ended.
			isTemporary := isNew || !root && isOwn(directory)
			if alone, err := sysutil.TryLock(directory); err == nil && alone && isTemporary && isAt(os.Lstat, path, directory) {
				os.Remove(path) // As long as there is an X server, the directory is not empty.
			}
			return nil
		})
		return nil
	}
	return context.Cause(ctx)
}

// isAt says whether an open file is still the one at a path. The function returns the information about the latter.
func isAt(stat func(path string) (fs.FileInfo, error), path string, file *os.File) bool {
	current, currentErr := stat(path)
	info, err := file.Stat()
	return currentErr == nil && err == nil && os.SameFile(current, info)
}

// isOwn says whether a file belongs to the current user.
func isOwn(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && int(info.Sys().(*syscall.Stat_t).Uid) == os.Getuid()
}
