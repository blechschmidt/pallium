//go:build 386 || arm

package sysutil

import "golang.org/x/sys/unix"

// The system calls without this number only support IDs of 16 bits.
const (
	setresuid = unix.SYS_SETRESUID32
	setresgid = unix.SYS_SETRESGID32
)
