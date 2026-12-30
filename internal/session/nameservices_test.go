package session

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// recordingMounter takes the place of a set of namespaces and reports the targets of the mounts.
type recordingMounter struct {
	targets chan []string
	done    chan struct{}

	mu  sync.Mutex
	err error
}

func newRecordingMounter() *recordingMounter {
	return &recordingMounter{targets: make(chan []string, 100), done: make(chan struct{})}
}

func (m *recordingMounter) Mount(_ context.Context, mounts []netns.Mount) error {
	var targets []string
	for _, mount := range mounts {
		if mount.Type != "tmpfs" || !mount.SkipMissing {
			return errors.New("the mount does not only cover a directory")
		}
		targets = append(targets, mount.Target)
	}
	m.targets <- targets
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

// fail makes all further mounts fail.
func (m *recordingMounter) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

func (m *recordingMounter) Done() <-chan struct{} { return m.done }

func (m *recordingMounter) expect(t *testing.T, want ...string) {
	t.Helper()
	select {
	case got := <-m.targets:
		if !slices.Equal(got, want) {
			t.Errorf("got mounts at %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("there is no mount at %q", want)
	}
}

func TestNameServiceGuard(t *testing.T) {
	parent := t.TempDir()
	first, second := filepath.Join(parent, "first"), filepath.Join(parent, "second")
	missing := filepath.Join(parent, "missing", "service")
	cleanup := new(sysutil.Cleanup)
	guard := watchNameServices([]string{first, second, missing}, cleanup)
	a, b := newRecordingMounter(), newRecordingMounter()
	for _, set := range []*recordingMounter{a, b} {
		if err := guard.hideFrom(t.Context(), set); err != nil {
			t.Fatal(err)
		}
		set.expect(t, first, second, missing) // The directories may exist.
	}

	for _, path := range []string{filepath.Join(parent, "other"), first} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	a.expect(t, first)
	b.expect(t, first)
	b.fail(errors.New("the namespaces do not exist"))
	close(b.done)
	if err := errors.Join(os.Remove(first), os.Mkdir(first, 0o755)); err != nil { // The service starts again.
		t.Fatal(err)
	}
	a.expect(t, first)
	if err := os.Rename(filepath.Join(parent, "other"), second); err != nil {
		t.Fatal(err)
	}
	a.expect(t, second)

	if err := cleanup.Run(); err != nil {
		t.Error(err)
	}
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(second, 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if len(a.targets) != 0 {
		t.Errorf("there is a mount at %q after the end", <-a.targets)
	}
}

func TestNameServiceGuardError(t *testing.T) {
	guard, set := &nameServiceGuard{directories: []string{"/run/service"}}, newRecordingMounter()
	want := errors.New("the reason")
	set.fail(want)
	if err := guard.hideFrom(t.Context(), set); err != want {
		t.Errorf("got the error %v, want %v", err, want)
	}
}

func TestNewEntries(t *testing.T) {
	event := func(mask uint32, name string) string {
		padded := name
		if name != "" {
			padded += strings.Repeat("\x00", 16-len(name)%16)
		}
		header, err := binary.Append(nil, binary.NativeEndian, unix.InotifyEvent{Wd: 1, Mask: mask, Len: uint32(len(padded))})
		if err != nil {
			t.Fatal(err)
		}
		return string(header) + padded
	}
	created := event(unix.IN_CREATE|unix.IN_ISDIR, "nscd")
	for _, test := range []struct {
		message  string
		want     []string
		complete bool
	}{
		{"", nil, true},
		{created, []string{"nscd"}, true},
		{created + event(unix.IN_MOVED_TO, "a.long.name.with.a.dot") + created, []string{"nscd", "a.long.name.with.a.dot", "nscd"}, true},
		{created + event(unix.IN_Q_OVERFLOW, ""), []string{"nscd", ""}, false},
		{created[:len(created)-1], []string{"nscd"}, true},
		{created[:unix.SizeofInotifyEvent-1], nil, true},
	} {
		if got, complete := newEntries([]byte(test.message)); !slices.Equal(got, test.want) || complete != test.complete {
			t.Errorf("%q: got %q, %t, want %q, %t", test.message, got, complete, test.want, test.complete)
		}
	}
}

// TestNameServiceGuardOverflow checks that a lost event does not reveal a service.
func TestNameServiceGuardOverflow(t *testing.T) {
	guard, set := &nameServiceGuard{directories: []string{"/run/a", "/run/b"}}, newRecordingMounter()
	guard.sets = append(guard.sets, set)
	message, err := binary.Append(nil, binary.NativeEndian, unix.InotifyEvent{Wd: -1, Mask: unix.IN_Q_OVERFLOW})
	if err != nil {
		t.Fatal(err)
	}
	guard.update(message)
	set.expect(t, "/run/a", "/run/b")
}
