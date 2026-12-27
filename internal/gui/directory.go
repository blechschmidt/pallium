package gui

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// lockTimeout limits how long a session waits for another one that removes something. This only takes a moment, but every user of the
// computer can keep a lock on the directory.
const lockTimeout = 5 * time.Second

// keepDirectory makes sure that the directory for the sockets of X servers exists until the cleanup. Usually, the system has created
// it. Otherwise, a session does so, and the last one that uses it removes it. If this happened earlier, the kernel would also remove
// the mounts that the other sessions have there.
func keepDirectory(ctx context.Context, path string, root bool, cleanup *sysutil.Cleanup) error {
	isNew := false
	directory, err := openShared(ctx, path, func() (directory *os.File, err error) {
		for range 10 { // Another session can remove the directory between the two calls, but hardly ever several times.
			isNew = makeDirectory(path, fs.ModeSticky|0o777) == nil
			if directory, err = os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY, 0); !errors.Is(err, fs.ErrNotExist) {
				break
			}
		}
		return directory, err
	})
	if err != nil {
		return err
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

// openShared opens a file or a directory that several sessions use, and gets a shared lock on it. The last session can remove it. If
// this happens meanwhile, openShared calls the function again.
func openShared(ctx context.Context, path string, open func() (*os.File, error)) (*os.File, error) {
	ctx, cancel := context.WithTimeout(ctx, lockTimeout)
	defer cancel()
	for ctx.Err() == nil {
		file, err := open()
		if err != nil {
			return nil, err
		}
		if err := sysutil.LockShared(ctx, file); err != nil {
			file.Close()
			return nil, err
		}
		if isAt(os.Stat, path, file) {
			return file, nil
		}
		file.Close()
	}
	return nil, context.Cause(ctx)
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
