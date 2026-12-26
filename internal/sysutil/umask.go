package sysutil

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// Umask returns the permissions that new files of the calling thread do not get. The system call umask would have to
// change them for a moment, which also affects other threads.
func Umask() (int, error) {
	// Otherwise, the thread could end while the file is open, and another one would go on reading it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	status, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		return 0, err
	}
	_, line, found := strings.Cut(string(status), "\nUmask:")
	if !found {
		return 0, errors.New("cannot determine the umask")
	}
	value, _, _ := strings.Cut(line, "\n")
	mask, err := strconv.ParseInt(strings.TrimSpace(value), 8, 32)
	if err != nil {
		return 0, fmt.Errorf("cannot determine the umask: %w", err)
	}
	return int(mask), nil
}
