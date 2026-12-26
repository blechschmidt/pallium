package tunnel

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
)

// The client of a VPN creates the network interface of the tunnel itself, and sets its addresses and routes. The traffic of
// the next hop uses the same routes as the programs of the hop, because only the client knows what is behind the tunnel. The
// following functions are for such programs.

// protectHost keeps the programs of the hop from changing the host, and from disturbing the same programs outside.
//
// This applies in particular to the DNS servers. The scripts of many clients send them to a service of the host over D-Bus,
// or to the program resolvconf, whose files belong to the host. If both are missing, they change /etc/resolv.conf, which is
// only that of the hop.
func (c Config) protectHost(ctx context.Context) error {
	// The clients vpnc, openconnect and pppd store their state in /run. Without root privileges, they could not do so.
	if err := c.Set.Separate(ctx, "/run", "dbus", "pppd", "vpnc"); err != nil {
		return err
	}
	var mounts []netns.Mount
	for _, path := range []string{"/sbin/resolvconf", "/usr/sbin/resolvconf", "/usr/bin/resolvconf"} {
		mounts = append(mounts, netns.Mount{Source: os.DevNull, Target: path, SkipMissing: true}) // It is not executable.
	}
	return c.Set.Mount(ctx, mounts)
}

// externalTunnel returns the tunnel of a client that has set up the network interface with the given name.
func (c Config) externalTunnel(name string, reach network.Reach) (*Tunnel, error) {
	device, err := network.End{Space: c.Set, Name: name}.Interface()
	if err != nil {
		return nil, err
	}
	defer device.Close()
	return &Tunnel{Device: name, MTU: device.MTU, Reach: reach}, nil
}

// ownServers returns the DNS servers in the file /etc/resolv.conf of the hop, which its programs can have changed.
func (c Config) ownServers(ctx context.Context) ([]netip.Addr, error) {
	content, err := c.Set.ReadFile(ctx, dns.ResolvConfPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return dns.ParseResolvConf(content), err
}

// addedServers does the same, but leaves out the servers that the hop has had from the beginning.
func (c Config) addedServers(ctx context.Context) ([]netip.Addr, error) {
	servers, err := c.ownServers(ctx)
	return slices.DeleteFunc(servers, func(server netip.Addr) bool { return slices.Contains(c.Uplink.DNS, server) }), err
}

// stopwatch measures how long something takes, but without the time that the user needs to answer questions.
type stopwatch struct {
	last    time.Time
	elapsed time.Duration
}

func newStopwatch() *stopwatch { return &stopwatch{last: time.Now()} }

// read returns the time so far. The argument says whether the user has been thinking about an answer since the last call.
func (s *stopwatch) read(isAnswering bool) time.Duration {
	now := time.Now()
	if !isAnswering {
		s.elapsed += now.Sub(s.last)
	}
	s.last = now
	return s.elapsed
}
