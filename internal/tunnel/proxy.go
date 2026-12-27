package tunnel

import (
	"cmp"
	"context"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netstack"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/proxy"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// deviceName is the name of the network interface of a tunnel.
const deviceName = "tun0"

// socksServer returns the proxy of a hop.
func socksServer(hop *hops.SOCKS) proxy.Server {
	server := proxy.Server{Protocol: proxy.SOCKS5, Address: hop.Address, Username: hop.Username, Password: hop.Password}
	if hop.Version == 4 {
		server.Protocol = proxy.SOCKS4
	}
	return server
}

// httpServer returns the proxy of a hop.
func httpServer(hop *hops.HTTP) proxy.Server {
	return proxy.Server{Protocol: proxy.HTTP, Address: hop.Address, Username: hop.Username, Password: hop.Password}
}

// startProxy sends the traffic of the next hop through a proxy. This is the task of the embedded network stack, unless the
// profile or the global configuration contains the name or the path of the program tun2socks.
func (c Config) startProxy(
	ctx context.Context, server proxy.Server, program string, pool *network.Pool, cleanup *sysutil.Cleanup,
) (*Tunnel, error) {
	program = cmp.Or(program, c.Programs[tun2socks])
	destinations := network.DefaultRoutes(c.Versions)
	if server.Protocol == proxy.SOCKS4 {
		destinations = network.DefaultRoutes([]network.Version{network.IPv4})
	}
	t := &Tunnel{
		Device: deviceName, MTU: network.MaxMTU, Reach: network.ReachOf(destinations),
		NoUDP: c.Uplink.NoUDP || server.Protocol != proxy.SOCKS5 || server.NoUDP,
	}
	networks, err := pool.TakeAll(c.Versions)
	if err != nil {
		return nil, err
	}
	link := network.Link{Inner: network.End{Space: c.Set, Name: t.Device}, Networks: networks}
	settings := network.Device{End: link.Inner, MTU: t.MTU, Addresses: link.InnerAddresses()}
	var user *security.User
	if program != "" {
		t.MTU, settings.MTU, settings.Persistent = tun2socksMTU, tun2socksMTU, true
		if c.Root {
			user = new(security.TemporaryUser())
			settings.Owner = user.UID
		}
	}
	device, err := settings.Create()
	if err != nil {
		return nil, err
	}
	defer device.Close()
	if err := link.Inner.RouteFrom(c.Next, destinations, t.Reach.Restricted(c.Versions, c.KillSwitch)); err != nil {
		return nil, err
	}
	var relay interface {
		sysutil.Background
		PID() int
	}
	if program != "" {
		device.Close() // Only one program can use it.
		relay, err = c.startTun2socks(ctx, program, user, link.Inner, server, cleanup)
	} else {
		relay, err = netstack.Start(ctx, device, netstack.Config{
			Addresses: link.OuterAddresses(), MTU: uint32(t.MTU), Proxy: &server,
		}, netstack.Options{Root: c.Root, Launch: c.Set.StartHelper, Quiet: c.Quiet}, cleanup)
	}
	if err != nil {
		return nil, err
	}
	c.watch(relay, cleanup, nil)
	t.Relays = []network.Relay{network.RelayOf(c.Set, relay.PID())}
	return t, nil
}
