package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// The files in the directory of a session.
const (
	// lockName is a file that the supervisor has locked as long as the session exists. The kernel removes the lock if the
	// supervisor is killed.
	lockName = "lock"
	// pidName contains the process ID of the supervisor.
	pidName = "pid"
	// stateName contains the [state]. It exists as soon as the setup is complete.
	stateName = "state"
	// controlName is the socket of the supervisor.
	controlName = "control"
	// etcName contains a directory for each set of namespaces, in which the changes to /etc are stored.
	etcName = "netns/etc"
)

const (
	// guardName is a file in the runtime directory. It is locked while the directory of a session is created, removed or
	// examined, so that nobody sees an incomplete one.
	guardName = "sessions.lock"
	// guardTimeout limits how long the cleanup waits for this lock. It is used for less than a second.
	guardTimeout = 30 * time.Second

	// maxSessions is the maximum number of sessions of a profile.
	maxSessions = 1024
)

const (
	// directoryMode is for directories that are on the way to files of the hops. With root privileges, the hops run
	// programs as other users.
	directoryMode fs.FileMode = 0o711
	// etcMode is the mode of directories whose content is visible for all users.
	etcMode fs.FileMode = 0o755
)

var (
	// ErrAlreadyRunning is the reason if a session cannot start, because the profile already has one.
	ErrAlreadyRunning = errors.New("the profile is already running")
	// ErrTooManySessions is the reason if there is no index for another session of a profile.
	ErrTooManySessions = fmt.Errorf("the profile already has %d sessions", maxSessions)
	// ErrNotFound is the reason if a profile has no running session with the requested index.
	ErrNotFound = errors.New("there is no such session")
	// errBeingSetUp is the reason if a session exists, but cannot be used yet.
	errBeingSetUp = errors.New("the session is still being set up")
)

// notFoundError is an [ErrNotFound] that mentions the index.
type notFoundError struct{ index int }

func (e notFoundError) Error() string {
	return fmt.Sprintf("there is no running session with the index %d", e.index)
}

func (e notFoundError) Is(target error) bool { return target == ErrNotFound }

// lockSessions keeps other processes from creating, removing or examining sessions until the result is closed.
func lockSessions(ctx context.Context, runtimeDir string) (*os.File, error) {
	return sysutil.OpenLocked(ctx, filepath.Join(runtimeDir, guardName))
}

// create creates the directory of a new session of a profile and returns it with the index of the session. If the
// profile is already running, this is an error, unless another session is wanted. The directory contains the socket for
// the given handler, so that other processes can stop the session from the beginning. The cleanup removes everything.
//
// It also removes the directories of all sessions whose supervisor has been killed. Not all of their profiles will run
// again, and the files can contain secrets.
func create(
	ctx context.Context, profile ProfileDir, another bool, handler netns.Handler, cleanup *sysutil.Cleanup,
) (Dir, int, error) {
	guard, err := lockSessions(ctx, profile.runtimeDir())
	if err != nil {
		return "", 0, err
	}
	defer guard.Close()
	if err := removeDead(profile.runtimeDir()); err != nil { // This is no reason to refuse a session of another profile.
		slog.Warn("cannot remove the files of a session that was killed", "error", err)
	}
	running, _, err := profile.examine()
	if err != nil {
		return "", 0, err
	}
	index := 0
	for slices.Contains(running, index) {
		if !another {
			return "", 0, ErrAlreadyRunning
		}
		index++
	}
	if index >= maxSessions {
		return "", 0, ErrTooManySessions
	}

	directory := profile.Session(index)
	var lock *os.File
	cleanup.Add(func() error { return directory.remove(lock) })
	if err := makeDirectory(string(profile), directoryMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", 0, err
	}
	if err := makeDirectory(string(directory), directoryMode); err != nil {
		return "", 0, err
	}
	if lock, err = sysutil.OpenLocked(ctx, directory.path(lockName)); err != nil {
		return "", 0, err
	}
	if err := os.WriteFile(directory.path(pidName), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		return "", 0, err
	}
	etc := directory.path(etcName)
	if err := errors.Join(makeDirectory(filepath.Dir(etc), directoryMode), makeDirectory(etc, etcMode)); err != nil {
		return "", 0, err
	}
	socket, err := netns.Listen(directory.path(controlName), handler)
	if err != nil {
		return "", 0, err
	}
	cleanup.Add(socket.Close)
	return directory, index, nil
}

// removeDead removes the directories of all sessions whose supervisor has been killed. The caller has locked the
// sessions.
func removeDead(runtimeDir string) error {
	profiles, err := profileDirs(runtimeDir)
	if err != nil {
		return err
	}
	var errs []error
	for _, profile := range profiles {
		_, dead, err := profile.examine()
		errs = append(errs, err)
		for _, index := range dead {
			errs = append(errs, os.RemoveAll(string(profile.Session(index))))
		}
		errs = append(errs, profile.removeIfEmpty())
	}
	return errors.Join(errs...)
}

// makeDirectory creates a directory with these permissions, whatever the umask is.
func makeDirectory(path string, mode fs.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// path returns the path of a file in the directory.
func (d Dir) path(name string) string { return filepath.Join(string(d), name) }

// profile returns the directory of the profile.
func (d Dir) profile() ProfileDir { return ProfileDir(filepath.Dir(string(d))) }

// remove removes the directory, and that of the profile if it has no other sessions. The end of the lock is the signal
// for other processes that nothing is left of the session.
func (d Dir) remove(lock *os.File) error {
	if lock != nil {
		defer lock.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), guardTimeout)
	defer cancel()
	guard, err := lockSessions(ctx, d.profile().runtimeDir())
	if err != nil {
		return err
	}
	defer guard.Close()
	if err := os.RemoveAll(string(d)); err != nil {
		return err
	}
	return d.profile().removeIfEmpty()
}

// removeIfEmpty removes the directory of the profile, unless it contains sessions.
func (d ProfileDir) removeIfEmpty() error {
	err := os.Remove(string(d))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTEMPTY) {
		return nil
	}
	return err
}

// Running returns the sorted indexes of the running sessions of a profile.
func (d ProfileDir) Running(ctx context.Context) ([]int, error) {
	if _, err := os.Stat(string(d)); errors.Is(err, fs.ErrNotExist) {
		return nil, nil // There is no need for the lock.
	}
	guard, err := lockSessions(ctx, d.runtimeDir())
	if err != nil {
		return nil, err
	}
	defer guard.Close()
	running, _, err := d.examine()
	return running, err
}

// examine returns the sorted indexes of the sessions that run, and those of others that have not been removed. The
// caller has locked the sessions.
func (d ProfileDir) examine() (running, dead []int, err error) {
	indexes, err := d.indexes()
	if err != nil {
		return nil, nil, err
	}
	for _, index := range indexes {
		alive, err := d.Session(index).isRunning()
		if err != nil {
			return nil, nil, fmt.Errorf("cannot determine whether the session %d still runs: %w", index, err)
		}
		if alive {
			running = append(running, index)
		} else {
			dead = append(dead, index)
		}
	}
	return running, dead, nil
}

// isRunning says whether the supervisor of the session still exists. The caller has locked the sessions.
func (d Dir) isRunning() (bool, error) {
	lock, err := os.Open(d.path(lockName))
	if errors.Is(err, fs.ErrNotExist) {
		return d.belongsToFormerVersion(), nil
	}
	if err != nil {
		return false, err
	}
	defer lock.Close()
	released, err := sysutil.TryLock(lock)
	return !released, err
}

// belongsToFormerVersion says whether a former version of pallium, which did not lock a file, still runs the session. The user can
// have installed the current version in the meantime, and it must not remove the files of this session.
func (d Dir) belongsToFormerVersion() bool {
	content, err := os.ReadFile(d.path(pidName))
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(content)))
	if err != nil {
		return false
	}
	commandLine, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	return err == nil && strings.Contains(string(commandLine), "pallium")
}

// The following types describe a running session for other processes. pallium itself needs only a part of them. The rest
// is for scripts, which can use a namespace with nsenter, for example.
type (
	state struct {
		// PID is the process ID of the supervisor. A signal to this process ends the session.
		PID int `json:"pid"`
		// Profile is the location of the profile.
		Profile string `json:"profile"`
		// Chain contains the hops, including those that pallium has added.
		Chain []hopState `json:"chain"`
		// Workdir is the property of the profile with this name.
		Workdir string `json:"workdir,omitempty"`
		// Account is the identity of the programs in the namespaces of the last hop.
		Account sandbox.Account `json:"account"`
		// Desktop is the access of these programs to the desktop of the user.
		Desktop desktopAccess `json:"desktop,omitzero"`
	}

	hopState struct {
		Netns netnsState `json:"netns"`
	}

	netnsState struct {
		// PID is the process ID of the init process.
		PID int `json:"pid"`
		// FD is the path of the network namespace.
		FD string `json:"fd"`
		// Etc is the path of the directory with the changes to /etc.
		Etc string `json:"etc"`
	}
)

// writeState stores the state of the session. Other processes see either nothing or the complete state.
func (d Dir) writeState(s state) error {
	content, err := json.Marshal(s)
	if err != nil {
		return err
	}
	temporary := d.path(stateName + ".new")
	if err := os.WriteFile(temporary, append(content, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, d.path(stateName))
}

func (d Dir) readState() (state, error) {
	content, err := os.ReadFile(d.path(stateName))
	if errors.Is(err, fs.ErrNotExist) {
		return state{}, errBeingSetUp
	}
	if err != nil {
		return state{}, err
	}
	var s state
	if err = json.Unmarshal(content, &s); err == nil && len(s.Chain) == 0 {
		err = errors.New("there are no namespaces")
	}
	if err != nil {
		return state{}, fmt.Errorf("invalid state in %s: %w", d.path(stateName), err)
	}
	return s, nil
}
