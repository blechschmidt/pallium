package sysutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// WithShortPath calls a function with another path for the same file. The kernel limits the path of a socket to 107 bytes, but the
// directories of the sessions can have longer ones.
func WithShortPath(path string, f func(short string) error) error {
	directory, err := os.OpenFile(filepath.Dir(path), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer directory.Close()
	return f(filepath.Join(DescriptorPath(directory), filepath.Base(path)))
}

// WorkingDirectory returns the current directory. In contrast to [os.Getwd], this works without access to the directory, for example
// if somebody runs pallium for another user in their own home directory.
func WorkingDirectory() (string, error) {
	directory, err := os.Getwd()
	if errors.Is(err, fs.ErrPermission) {
		directory, err = unix.Getwd()
	}
	return directory, err
}

// DescriptorPath returns a path that leads to an open file, even if its own path leads somewhere else in the meantime.
func DescriptorPath(file *os.File) string { return "/proc/self/fd/" + strconv.Itoa(int(file.Fd())) }
