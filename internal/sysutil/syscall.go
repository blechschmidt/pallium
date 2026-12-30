package sysutil

import "golang.org/x/sys/unix"

// Retry repeats a system call that has been interrupted by a signal.
func Retry[T any](call func() (T, error)) (T, error) {
	for {
		if result, err := call(); err != unix.EINTR {
			return result, err
		}
	}
}
