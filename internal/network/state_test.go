package network

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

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
