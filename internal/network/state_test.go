package network

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/nft"
)

func openState(t *testing.T, path string) *os.File {
	t.Helper()
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}

func TestState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	want := sharedState{Forwarding: map[Version]*forwarding{
		IPv4: {
			Parameters: map[string]string{"net/ipv4/ip_forward": "0"}, LRO: []string{"eth0"}, Table: true,
			Policy: nft.PolicyAccept, Rules: map[string]int{"ip filter FORWARD": 2},
		},
		IPv6: {Parameters: map[string]string{"net/ipv6/conf/all/forwarding": "0"}},
	}, Ports: map[string][]port{"pal0": {{Name: "eth0", Up: true}, {Name: "eth1", LRO: true}}}}
	if err := writeState(openState(t, path), want); err != nil {
		t.Fatal(err)
	}
	// Another process, which has its own file position
	if got, err := readState(openState(t, path)); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v (%v), want %+v", got, err, want)
	}
	// A shorter state must not leave anything of the longer one.
	want = sharedState{Forwarding: map[Version]*forwarding{IPv6: {Table: true}}, Ports: map[string][]port{}}
	if err := writeState(openState(t, path), want); err != nil {
		t.Fatal(err)
	}
	if got, err := readState(openState(t, path)); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v (%v), want %+v", got, err, want)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// This is what remains if the process is killed before it has cut off the rest of a longer state.
	if err := os.WriteFile(path, append(content, content[:10]...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readState(openState(t, path)); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("with the end of another state: got %+v (%v), want %+v", got, err, want)
	}
	for _, incomplete := range []string{
		"", "null", "{}", string(content[:len(content)-1]), `{"Forwarding": {"4": {"Table": true}}, "Ports": "of another version"}`,
	} {
		if err := os.WriteFile(path, []byte(incomplete), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readState(openState(t, path))
		if err != nil || got.Forwarding == nil || got.Ports == nil || len(got.Forwarding)+len(got.Ports) > 0 {
			t.Errorf("%q: got %+v (%v), want an empty state", incomplete, got, err)
		}
	}
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	first, err := openLocked(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := openLocked(ctx, path); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), path) {
		t.Errorf("the lock of another process: got the error %v", err)
	}

	time.AfterFunc(50*time.Millisecond, func() { first.Close() })
	second, err := openLocked(t.Context(), path)
	if err != nil {
		t.Fatalf("the lock has been released: %v", err)
	}
	second.Close()

	link := path + "-link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openLocked(t.Context(), link); !errors.Is(err, unix.ELOOP) {
		t.Errorf("a symbolic link: got the error %v", err)
	}
}

// TestSharedLock checks that the last user of a file finds out that there is no other one.
func TestSharedLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	users := []*os.File{openState(t, path), openState(t, path)}
	for i, user := range users {
		if alone, err := tryLock(user); err != nil || alone != (i == 0) {
			t.Errorf("user %d is alone: %t (%v)", i, alone, err)
		}
		if err := flock(user, unix.LOCK_SH); err != nil {
			t.Fatal(err)
		}
	}
	for i, user := range users {
		if alone, err := tryLock(user); err != nil || alone != (i == 1) {
			t.Errorf("at the end, user %d is alone: %t (%v)", i, alone, err)
		}
		user.Close()
	}
}
