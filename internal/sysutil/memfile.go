package sysutil

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// MemoryFile returns a file in memory with the given content, which a program can read once, for example as its standard
// input. In contrast to a pipe, the length is not limited, and nothing has to run in the background.
func MemoryFile(name, content string) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC)
	if err != nil {
		return nil, os.NewSyscallError("memfd_create", err)
	}
	file := os.NewFile(uintptr(fd), name)
	if _, err = file.WriteString(content); err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
