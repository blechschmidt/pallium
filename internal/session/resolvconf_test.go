package session

import (
	"context"
	"errors"
	"net/netip"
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
}

func (r *recordingReplacer) ReplaceFiles(_ context.Context, files map[string]netns.File) error {
	file, ok := files[dns.ResolvConfPath]
	if !ok || len(files) != 1 || file.Mode != 0o644 {
		return errors.New("these are other files")
	}
	r.versions = append(r.versions, string(file.Content))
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
		if err := p.addUser(t.Context(), set); err != nil {
			t.Error(err)
		}
	}
	early.expect(t) // The servers have not changed yet.

	p.change(serversOf("127.0.0.53", "192.0.2.1", "10.112.108.1", "2001:db8::1", "fd70::1", "::1"))
	const first = "nameserver 192.0.2.1\nnameserver 2001:db8::1\n"
	early.expect(t, first)
	p.change(serversOf("127.0.0.1", "10.112.108.1")) // Programs could not reach any of these servers.
	early.expect(t, first)
	servers := serversOf("192.0.2.2", "::1")
	servers.ResolvConf = []byte("search example.org\nnameserver 192.0.2.2\nnameserver ::1\noptions edns0")
	p.change(servers)
	const second = "search example.org\noptions edns0\nnameserver 192.0.2.2\n"
	for _, set := range []*recordingReplacer{early, broken, removed} { // The problem of one set does not affect the others.
		set.expect(t, first, second)
	}
	if err := p.addUser(t.Context(), late); err != late.err {
		t.Errorf("got the error %v, want %v", err, late.err)
	}
	late.expect(t, second)
	if want := serversOf("192.0.2.2", "::1").DNS; !slices.Equal(servers.DNS, want) {
		t.Errorf("the argument has changed to %v", servers.DNS)
	}
}
