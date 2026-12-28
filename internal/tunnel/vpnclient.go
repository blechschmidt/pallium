package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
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

// keepRoutes makes sure that the programs of the hop can find the server of the VPN again after an interruption. If they keep the
// network interface in the meantime, all routes still lead into it.
func (c Config) keepRoutes() error {
	routes, err := c.Uplink.Link.KeepRoutes(c.Uplink.DNS...)
	if err != nil {
		return err
	}
	return c.Uplink.FollowServers(routes.Add)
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

// uplinkServers contains all DNS servers that the hop has got from the previous one so far.
type uplinkServers struct {
	mu      sync.Mutex
	servers []netip.Addr
}

// knowUplinkServers returns the servers of the hop, including those that it gets later.
func (c Config) knowUplinkServers() (*uplinkServers, error) {
	u := &uplinkServers{servers: slices.Clone(c.Uplink.DNS)}
	return u, c.Uplink.FollowServers(func(servers ...netip.Addr) error {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.servers = append(u.servers, u.others(servers)...)
		return nil
	})
}

// others returns those of the given servers that are not from the previous hop. The caller has locked the mutex.
func (u *uplinkServers) others(servers []netip.Addr) []netip.Addr {
	return slices.DeleteFunc(slices.Clone(servers), func(server netip.Addr) bool { return slices.Contains(u.servers, server) })
}

// addedServers returns the DNS servers that the programs of the hop have added to its file /etc/resolv.conf.
func (c Config) addedServers(ctx context.Context, uplink *uplinkServers) ([]netip.Addr, error) {
	content, err := c.readFile(ctx, dns.ResolvConfPath)
	uplink.mu.Lock()
	defer uplink.mu.Unlock()
	return uplink.others(dns.ParseResolvConf(content)), err
}

// readFile returns the content of a file of the hop. If the file does not exist, the result is nil.
func (c Config) readFile(ctx context.Context, path string) ([]byte, error) {
	content, err := c.Set.ReadFile(ctx, path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return content, err
}

// serversIn returns the DNS servers in a file that programs of the hop write, and passes on later changes until the cleanup.
func (c Config) serversIn(
	ctx context.Context, path string, parse func(content []byte) Servers, cleanup *sysutil.Cleanup,
) (Servers, error) {
	look := func(ctx context.Context) (Servers, error) {
		content, err := c.readFile(ctx, path)
		return parse(content), err
	}
	awaitChange, watchErr := c.watchDirectory(filepath.Dir(path), cleanup) // from now on, so no change gets lost
	servers, err := look(ctx)
	switch {
	case err != nil:
		return Servers{}, err
	case watchErr != nil:
		slog.Warn("If the hop changes its DNS servers later, programs continue to use the old ones.", "hop", c.Index, "error", watchErr)
	default:
		go c.followServers(servers, awaitChange, look)
	}
	return servers, nil
}

// watchDirectory returns a function that waits until a program has written a file in a directory of the hop. It returns false
// after the cleanup.
func (c Config) watchDirectory(directory string, cleanup *sysutil.Cleanup) (func() bool, error) {
	root, err := c.Set.OpenRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	path := fmt.Sprintf("/proc/self/fd/%d%s", root.Fd(), directory)
	events, err := sysutil.WatchDirectories(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO, path)
	if err != nil {
		return nil, err
	}
	cleanup.Add(events.Close)
	buffer := make([]byte, 4<<10)
	return func() bool {
		_, err := events.Read(buffer)
		return err == nil
	}, nil
}

// followServers looks for the DNS servers after every possible change, and passes them on if they are different. If there are
// none, the old ones remain. The function returns as soon as awaitChange returns false.
func (c Config) followServers(current Servers, awaitChange func() bool, look func(context.Context) (Servers, error)) {
	for awaitChange() {
		servers, err := look(context.Background())
		switch {
		case err != nil:
			slog.Debug("cannot find out the DNS servers of a hop", "hop", c.Index, "error", err) // Usually, the session ends.
		case len(servers.DNS) > 0 && !reflect.DeepEqual(servers, current):
			current = servers
			c.ChangeServers(servers)
		}
	}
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
