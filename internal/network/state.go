package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// lockTimeout limits how long the cleanup waits for other sessions. Changes take less than a second.
	lockTimeout = 30 * time.Second
	// lockInterval is the time between two attempts to get a lock.
	lockInterval = 10 * time.Millisecond
)

// sharedState is what the sessions on a host have to know about each other. It is in a file that exists as long as there
// is a session. Every session has a shared lock on this file, which the kernel removes together with the process. An
// exclusive lock on another file, which always exists, protects all accesses.
type sharedState struct {
	// Forwarding contains the original state for each IP version for which pallium has enabled forwarding.
	Forwarding map[Version]*forwarding
	// Ports contains the original state of the interfaces that are connected with a [Bridge], by its name.
	Ports map[string][]port
}

// readState reads the state from its file. A file without a complete state does not count, because pallium writes the
// state before it changes anything.
func readState(file *os.File) (sharedState, error) {
	content, err := io.ReadAll(io.NewSectionReader(file, 0, 1<<62))
	if err != nil {
		return sharedState{}, err
	}
	var state sharedState
	if json.NewDecoder(bytes.NewReader(content)).Decode(&state) != nil {
		state = sharedState{}
	}
	if state.Forwarding == nil {
		state.Forwarding = make(map[Version]*forwarding)
	}
	if state.Ports == nil {
		state.Ports = make(map[string][]port)
	}
	return state, nil
}

// writeState writes the state to its file. It does not replace the file, because the locks belong to it. There is always
// a complete state: if the process is killed, the end of the previous one can follow, which readState ignores.
func writeState(file *os.File, state sharedState) error {
	content, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if _, err := file.WriteAt(content, 0); err != nil {
		return err
	}
	return file.Truncate(int64(len(content)))
}

// openLocked opens a file, which it creates if necessary, and waits until it has an exclusive lock on it. Closing the
// file removes the lock.
func openLocked(ctx context.Context, path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		locked, err := tryLock(file)
		if locked {
			return file, nil
		}
		if err == nil {
			select {
			case <-time.After(lockInterval):
				continue
			case <-ctx.Done():
				err = fmt.Errorf("another process has locked %s: %w", path, context.Cause(ctx))
			}
		}
		file.Close()
		return nil, err
	}
}

// tryLock tries to get an exclusive lock on a file. It returns false if another process has a lock.
func tryLock(file *os.File) (bool, error) {
	err := flock(file, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

func flock(file *os.File, operation int) error {
	for {
		if err := unix.Flock(int(file.Fd()), operation); err != unix.EINTR {
			return os.NewSyscallError("flock", err)
		}
	}
}

// statePath returns the file for the state of the network namespace of the calling thread. Several of them can use the
// same directory.
func statePath(directory string) (string, error) {
	socket, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(socket)
	if cookie, err := unix.GetsockoptUint64(socket, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE); err == nil {
		return filepath.Join(directory, fmt.Sprintf("network-%d.json", cookie)), nil
	}
	// Before Linux 5.14, there is only the inode. The number can belong to another namespace later.
	var stat unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &stat); err != nil {
		return "", err
	}
	return filepath.Join(directory, fmt.Sprintf("network-inode-%d.json", stat.Ino)), nil
}
