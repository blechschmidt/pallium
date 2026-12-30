package session

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// createSession creates the directory of a session, as a supervisor does.
func createSession(t *testing.T, profile ProfileDir, another bool) (Dir, int, *sysutil.Cleanup) {
	t.Helper()
	cleanup := new(sysutil.Cleanup)
	t.Cleanup(func() { cleanup.Run() })
	directory, index, err := create(t.Context(), profile, another, netns.Handler{}, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	return directory, index, cleanup
}

func expectRunning(t *testing.T, profile ProfileDir, want ...int) {
	t.Helper()
	if got, err := profile.Running(t.Context()); err != nil || !slices.Equal(got, want) {
		t.Errorf("got the running sessions %v (%v), want %v", got, err, want)
	}
}

func TestSessionFiles(t *testing.T) {
	// The permissions must not depend on the umask.
	defer unix.Umask(unix.Umask(0o077))
	runtimeDir := t.TempDir()
	profile := NewProfileDir(runtimeDir, "file:///profile.json")
	expectRunning(t, profile)

	first, index, endFirst := createSession(t, profile, false)
	if index != 0 || first != profile.Session(0) {
		t.Errorf("got the index %d and the directory %s", index, first)
	}
	expectRunning(t, profile, 0)
	if _, _, err := create(t.Context(), profile, false, netns.Handler{}, new(sysutil.Cleanup)); err != ErrAlreadyRunning {
		t.Errorf("got the error %v for another session, want %v", err, ErrAlreadyRunning)
	}
	second, index, endSecond := createSession(t, profile, true)
	if index != 1 || second != profile.Session(1) {
		t.Errorf("got the index %d and the directory %s for another session", index, second)
	}
	expectRunning(t, profile, 0, 1)

	if _, err := first.readState(); err != errBeingSetUp {
		t.Errorf("got the error %v during the setup, want %v", err, errBeingSetUp)
	}
	want := state{PID: os.Getpid(), Chain: []hopState{{netnsState{PID: 123, FD: "/proc/123/ns/net", Etc: "/etc"}}}, Workdir: "a <b>"}
	if err := first.writeState(want); err != nil {
		t.Fatal(err)
	}
	if got, err := first.readState(); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got the state %+v (%v), want %+v", got, err, want)
	}
	if content, err := os.ReadFile(first.path("pid")); err != nil || string(content) != strconv.Itoa(os.Getpid()) {
		t.Errorf("got the process ID %q (%v)", content, err)
	}
	modes := make(map[string]fs.FileMode)
	err := filepath.WalkDir(runtimeDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		name, err := filepath.Rel(string(profile), path)
		if path != runtimeDir && path != string(second) {
			modes[name] = info.Mode()
		}
		if path == string(second) {
			return fs.SkipDir
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]fs.FileMode{
		".": fs.ModeDir | 0o711, "session_0": fs.ModeDir | 0o711, "../sessions.lock": 0o600,
		"session_0/lock": 0o600, "session_0/pid": 0o600, "session_0/state": 0o600,
		"session_0/control": fs.ModeSocket | 0o600, "session_0/netns": fs.ModeDir | 0o711, "session_0/netns/etc": fs.ModeDir | 0o755,
	}; !reflect.DeepEqual(modes, want) {
		t.Errorf("got the files %v, want %v", modes, want)
	}

	if err := endFirst.Run(); err != nil {
		t.Error(err)
	}
	expectRunning(t, profile, 1)
	if _, err := os.Stat(string(first)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the directory of a session remains: %v", err)
	}
	// The first unused index
	if _, index, _ := createSession(t, profile, true); index != 0 {
		t.Errorf("got the index %d, want 0", index)
	}
	if err := profile.Session(0).remove(nil); err != nil {
		t.Error(err)
	}
	if err := endSecond.Run(); err != nil {
		t.Error(err)
	}
	if entries, err := os.ReadDir(runtimeDir); err != nil || len(entries) != 1 {
		t.Errorf("got %v (%v) in the runtime directory after all sessions, want only the lock", entries, err)
	}
}

// TestDeadSessions checks that sessions whose supervisor has been killed do not count, and that the next one removes
// them, even if it has another profile.
func TestDeadSessions(t *testing.T) {
	runtimeDir := t.TempDir()
	profile := NewProfileDir(runtimeDir, "file:///profile.json")
	sessions := make([]Dir, 5)
	for i := range sessions {
		sessions[i], _, _ = createSession(t, profile, true)
	}
	other, otherDead := NewProfileDir(runtimeDir, "file:///other.json"), NewProfileDir(runtimeDir, "random:dead")
	createSession(t, other, false)
	createSession(t, other, true)
	createSession(t, otherDead, false)
	kill := func(d Dir) { // removes the lock
		t.Helper()
		if err := os.Rename(d.path(lockName), d.path("old")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.path(lockName), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kill(sessions[0])
	kill(sessions[3])
	kill(other.Session(0))
	kill(otherDead.Session(0))
	// The supervisor was killed before it could create all files.
	for _, name := range []string{lockName, pidName} {
		if err := os.Remove(sessions[4].path(name)); err != nil {
			t.Fatal(err)
		}
	}
	expectRunning(t, profile, 1, 2)

	if _, index, _ := createSession(t, profile, false); index != 0 {
		t.Errorf("got the index %d, want that of the dead session", index)
	}
	expectRunning(t, profile, 0, 1, 2)
	expectRunning(t, other, 1)
	for _, path := range []string{sessions[0].path("old"), string(sessions[3]), string(sessions[4]), string(other.Session(0)), string(otherDead)} {
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s of a dead session remains: %v", path, err)
		}
	}
}

// TestUnremovableSession checks that a session starts even if the files of another one, which was killed, cannot be
// removed.
func TestUnremovableSession(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can remove everything")
	}
	runtimeDir := t.TempDir()
	profile, broken := NewProfileDir(runtimeDir, "file:///profile.json"), NewProfileDir(runtimeDir, "file:///broken.json")
	directory := string(broken.Session(0))
	if err := os.MkdirAll(filepath.Join(directory, "file"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(directory, 0o700)
	createSession(t, profile, false)
	expectRunning(t, profile, 0)
	if _, err := os.Stat(directory); err != nil {
		t.Errorf("the test is not valid: %v", err)
	}
}

// TestFormerVersion checks that the directory of a session of a former version is not removed while it runs.
func TestFormerVersion(t *testing.T) {
	runtimeDir := t.TempDir()
	profile := NewProfileDir(runtimeDir, "file:///profile.json")
	program := exec.Command("sleep", "60")
	program.Args[0] = "/usr/bin/pallium"
	other := exec.Command("sleep", "60")
	for _, cmd := range []*exec.Cmd{program, other} {
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cmd.Process.Kill(); cmd.Wait() }()
	}
	for i, pid := range []string{strconv.Itoa(program.Process.Pid), strconv.Itoa(other.Process.Pid), "invalid"} {
		if err := os.MkdirAll(string(profile.Session(i)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(profile.Session(i).path(pidName), []byte(pid), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The kernel shows the new command line only after execve.
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline) && !profile.Session(0).belongsToFormerVersion(); {
		time.Sleep(time.Millisecond)
	}
	expectRunning(t, profile, 0)
	if _, _, err := create(t.Context(), profile, false, netns.Handler{}, new(sysutil.Cleanup)); err != ErrAlreadyRunning {
		t.Errorf("got the error %v, want %v", err, ErrAlreadyRunning)
	}
}

func TestTooManySessions(t *testing.T) {
	runtimeDir := t.TempDir()
	profile := NewProfileDir(runtimeDir, "file:///profile.json")
	for i := range maxSessions {
		if err := os.MkdirAll(string(profile.Session(i)), 0o700); err != nil {
			t.Fatal(err)
		}
		lock, err := sysutil.OpenLocked(t.Context(), profile.Session(i).path(lockName))
		if err != nil {
			t.Skipf("the system limits the number of open files: %v", err)
		}
		defer lock.Close()
	}
	if _, _, err := create(t.Context(), profile, true, netns.Handler{}, new(sysutil.Cleanup)); err != ErrTooManySessions {
		t.Errorf("got the error %v, want %v", err, ErrTooManySessions)
	}
}

// TestCreateFails checks that nothing is left if the directory cannot be created completely.
func TestCreateFails(t *testing.T) {
	runtimeDir := t.TempDir()
	guard, err := lockSessions(t.Context(), runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	profile := NewProfileDir(runtimeDir, "file:///profile.json")
	ctx, cancel := context.WithCancelCause(t.Context())
	reason := errors.New("the user does not want to wait")
	cancel(reason)
	var cleanup sysutil.Cleanup
	if _, _, err := create(ctx, profile, false, netns.Handler{}, &cleanup); !errors.Is(err, reason) {
		t.Errorf("got the error %v, want %v", err, reason)
	}
	guard.Close()
	if err := cleanup.Run(); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(string(profile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the directory of the profile exists: %v", err)
	}
}

func TestReadState(t *testing.T) {
	directory := Dir(t.TempDir())
	for _, content := range []string{"{", "{}", `{"pid": 1, "chain": []}`} {
		if err := os.WriteFile(directory.path(stateName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := directory.readState(); err == nil || !strings.HasPrefix(err.Error(), "invalid state in "+string(directory)) {
			t.Errorf("%s: got the error %v", content, err)
		}
	}
	if got, want := fmt.Sprint(notFoundError{3}), "there is no running session with the index 3"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
