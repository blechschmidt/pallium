package sysutil

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// WatchDirectories returns a file from which the kernel reports events in directories, see inotify(7). The mask says which
// events. Directories that do not exist are ignored.
func WatchDirectories(mask uint32, paths ...string) (*os.File, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, os.NewSyscallError("inotify_init1", err)
	}
	events := os.NewFile(uintptr(fd), "inotify")
	for _, path := range paths {
		_, err := unix.InotifyAddWatch(fd, path, mask|unix.IN_ONLYDIR)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			events.Close()
			return nil, &os.PathError{Op: "inotify_add_watch", Path: path, Err: err}
		}
	}
	return events, nil
}
