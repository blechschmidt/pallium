package session

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/tunnel"
)

// recordingReplacer takes the place of a set of namespaces and keeps the versions of resolv.conf.
type recordingReplacer struct {
	versions []string
	err      error
	done     chan struct{}

	// content is the file as the programs see it, and readErr the reason why nobody can read it.
	content string
	readErr error
}

func (r *recordingReplacer) ReadFile(_ context.Context, path string) ([]byte, error) {
	if path != dns.ResolvConfPath {
		return nil, errors.New("this is another file")
	}
	return []byte(r.content), r.readErr
}

func (r *recordingReplacer) ReplaceFiles(_ context.Context, files map[string]netns.File) error {
	file, ok := files[dns.ResolvConfPath]
	if !ok || len(files) != 1 || file.Mode != 0o644 {
		return errors.New("these are other files")
	}
	r.versions = append(r.versions, string(file.Content))
	if r.err == nil {
		r.content = string(file.Content)
	}
	return r.err
}

func (r *recordingReplacer) Done() <-chan struct{} { return r.done }

func (r *recordingReplacer) expect(t *testing.T, want ...string) {
	t.Helper()
	if !slices.Equal(r.versions, want) {
		t.Errorf("got the files %q, want %q", r.versions, want)
	}
}

func serversOf(addresses ...string) tunnel.Servers {
	var servers tunnel.Servers
	for _, address := range addresses {
		servers.DNS = append(servers.DNS, netip.MustParseAddr(address))
	}
	return servers
}

func TestProvider(t *testing.T) {
	p := &provider{hop: 1, ownServer: serversOf("10.112.108.1", "fd70::1").DNS}
	early, broken, removed, late := new(recordingReplacer), new(recordingReplacer), new(recordingReplacer), new(recordingReplacer)
	broken.err, removed.err, late.err = errors.New("broken"), errors.New("removed"), errors.New("late")
	removed.done = make(chan struct{})
	close(removed.done)
	for _, set := range []*recordingReplacer{broken, removed, early} {
		if err := p.addUser(t.Context(), set, nil); err != nil {
			t.Error(err)
		}
	}
	early.expect(t) // The servers have not changed yet.
	var prepared [][]netip.Addr
	prepare := func(servers ...netip.Addr) error {
		if len(early.versions) > len(prepared) {
			t.Error("the programs already know the new servers")
		}
		prepared = append(prepared, servers)
		return errors.New("broken") // This must not affect the others.
	}
	if err := p.follow(prepare); err != nil || prepared != nil {
		t.Errorf("got the servers %v (%v) although they have not changed", prepared, err)
	}

	p.change(serversOf("127.0.0.53", "192.0.2.1", "10.112.108.1", "2001:db8::1", "fd70::1", "::1"))
	const first = "nameserver 192.0.2.1\nnameserver 2001:db8::1\n"
	early.expect(t, first)
	p.change(serversOf("127.0.0.1", "10.112.108.1")) // Programs could not reach any of these servers.
	early.expect(t, first)
	servers := serversOf("192.0.2.2", "::1")
	servers.ResolvConf = []byte("search example.org\nnameserver 192.0.2.2\nnameserver ::1\noptions edns0")
	p.change(servers)
	const second = "search example.org\noptions edns0\nnameserver 192.0.2.2\n"
	for _, set := range []*recordingReplacer{early, broken, removed} { // An error affects neither the others nor the next attempt.
		set.expect(t, first, second)
	}
	if err := p.addUser(t.Context(), late, nil); err != late.err {
		t.Errorf("got the error %v, want %v", err, late.err)
	}
	late.expect(t, second)
	if err := p.follow(prepare); err == nil {
		t.Error("the error is missing")
	}
	want := [][]netip.Addr{serversOf("192.0.2.1", "2001:db8::1").DNS, serversOf("192.0.2.2").DNS, serversOf("192.0.2.2").DNS}
	if !reflect.DeepEqual(prepared, want) {
		t.Errorf("got the servers %v, want %v", prepared, want)
	}
	if err := (*provider)(nil).follow(prepare); err != nil || len(prepared) != len(want) {
		t.Errorf("got the servers %v (%v) from nobody", prepared, err)
	}
	if want := serversOf("192.0.2.2", "::1").DNS; !slices.Equal(servers.DNS, want) {
		t.Errorf("the argument has changed to %v", servers.DNS)
	}
}

// TestProviderOwnServers checks that a hop keeps the servers that one of its programs has set, for example the script of a VPN.
func TestProviderOwnServers(t *testing.T) {
	const original, first, second = "nameserver 192.0.2.1\n", "nameserver 192.0.2.2\n", "nameserver 192.0.2.3\n"
	p := &provider{hop: 1}
	var follower, own, later, removed, broken recordingReplacer
	removed.readErr, broken.readErr = &fs.PathError{Op: "open", Path: dns.ResolvConfPath, Err: fs.ErrNotExist}, errors.New("broken")
	for _, set := range []*recordingReplacer{&follower, &own, &later, &removed, &broken} {
		set.content = original
		if err := p.addUser(t.Context(), set, []byte(original)); err != nil {
			t.Error(err)
		}
	}
	own.content = "nameserver 9.9.9.9\n"
	p.change(serversOf("192.0.2.2"))
	later.content += "search example.org\n"
	p.change(serversOf("192.0.2.3"))
	follower.expect(t, first, second)
	later.expect(t, first)
	for _, set := range []*recordingReplacer{&own, &removed, &broken} {
		set.expect(t)
	}
}
