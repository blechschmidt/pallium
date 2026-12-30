package network

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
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
