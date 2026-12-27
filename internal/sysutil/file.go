package sysutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// ReadRegularFile reads a file of a user, whatever it is. If there is no such file, or if it is not a regular one, there is no
// content. If the file has more bytes than the limit, this is an error.
func ReadRegularFile(path string, limit int) ([]byte, error) {
	// Even opening a pipe or a device for reading can have an effect. This is not the case for a location in the file system.
	location, err := os.OpenFile(path, unix.O_PATH, 0)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer location.Close()
	info, err := location.Stat()
	if err != nil || !info.Mode().IsRegular() { // for example /dev/null
		return nil, err
	}
	file, err := os.Open(DescriptorPath(location))
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: errors.Unwrap(err)}
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err == nil && len(content) > limit {
		err = fmt.Errorf("%s has more than %d bytes", path, limit)
	}
	return content, err
}
