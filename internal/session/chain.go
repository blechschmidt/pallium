package session

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/dhcp"
	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/forward"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/slirp"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// The names of the network interfaces in the namespaces of a session. Those on the host are generated.
const (
	previousName = "previous" // to the previous hop, or to the host
	nextName     = "next"     // to the next hop
	bridgeName   = "bridge"   // from the last hop to the host
)

// deliveryTimeout limits how long the last data of all programs can take to arrive at the end of a session.
const deliveryTimeout = 10 * time.Second

// chain builds the namespaces of a session one after another, and connects each with the previous one.
type chain struct {
	plan
	runtimeDir string
	directory  Dir
	hops       []hops.Hop
	// end ends the session, for the given reason.
	end     context.CancelCauseFunc
	cleanup *sysutil.Cleanup

	host *network.Host // nil if the session does not change the network of the host
	pool *network.Pool
	// versions contains the IP versions that the system supports. Every link has a network of each.
	versions []network.Version
	// available contains those with which the last set of namespaces reaches the internet.
	available []network.Version
	// mtu is the MTU of further links. If it is zero, the default applies.
	mtu int
	// sets contains the namespaces of the hops that have been connected so far.
	sets []*netns.Namespace
	// relays contains the IDs of other processes that pass data on between the session and the network of the host.
	relays []network.Relay
	// resolvConf is the content of /etc/resolv.conf for the next hop. If it is nil, there is no such file.
	resolvConf []byte
	// localServer is the DNS server in resolvConf if it only answers the host itself, and there is no other one.
	localServer netip.Addr
	// forwarder is the DNS server in resolvConf if it is a network stack in user space that asks the one of the host.
	forwarder netip.Addr
}

// completeChain makes sure that there is a namespace for the programs of the user behind the last hop.
func completeChain(chain []hops.Hop) []hops.Hop {
	if len(chain) > 0 {
		// A dummy does nothing that could interfere with the programs. Its DNS servers, however, are for the next hop.
		if last, ok := chain[len(chain)-1].(*hops.Dummy); ok && last.DNS == nil {
			return chain
		}
	}
	return append(slices.Clone(chain), &hops.Dummy{})
}

// etcDir returns the directory with the changes to /etc in the namespaces of a hop.
func (c *chain) etcDir(index int) string {
	return filepath.Join(c.directory.path(etcName), strconv.Itoa(index))
}

// usesSlirp says whether a network stack in user space connects the session with the network of the host.
func usesSlirp(c config.Config, root bool) bool { return !root || c.Network.ForceSlirp }

// connect builds the whole chain.
func (c *chain) connect(ctx context.Context) error {
	c.pool = network.NewPool()
	c.versions = network.Versions()
	var err error
	if c.resolvConf, c.localServer, err = hostResolvConf(); err != nil {
		return err
	}
	if !usesSlirp(c.Config, c.Root) || c.Config.Network.Bridge != nil {
		if c.host, err = network.OpenHost(ctx, network.Current, c.runtimeDir); err != nil {
			return err
		}
		c.cleanup.Add(c.host.Close)
	}
	deliveryDeadline := sync.OnceValue(func() time.Time { return time.Now().Add(deliveryTimeout) })
	for i, hop := range c.hops {
		if err := c.addHop(ctx, i, hop); err != nil {
			return fmt.Errorf("cannot set up hop %d (%s): %w", i, hop.Type(), err)
		}
		if i == len(c.hops)-1 {
			if err := c.connectHost(ctx); err != nil {
				return err
			}
		}
		// The programs can use the network up to their end, and what they have sent arrives before it disappears.
		c.cleanup.Add(func() error {
			err := c.sets[i].EndPrograms()
			ctx, cancel := context.WithDeadline(context.Background(), deliveryDeadline())
			defer cancel()
			network.AwaitDelivery(ctx, c.sets[i], c.relays...)
			return err
		})
	}
	if c.localServer.IsValid() {
		slog.Warn("Programs may be unable to look up names, because the DNS server of the system only answers the system "+
			"itself. Set another one with the property \"dns\" of a hop.", "server", c.localServer)
	}
	return nil
}

// connectHost gives the host access to the last hop: to some ports, and to the network behind it.
func (c *chain) connectHost(ctx context.Context) error {
	if err := forward.Start(c.Config.Network.PortForwarding.Local, c.sets[len(c.sets)-1], c.cleanup); err != nil {
		return err
	}
	return c.addBridge(ctx)
}

// addHop creates the namespaces of a hop and connects them with the previous ones.
func (c *chain) addHop(ctx context.Context, index int, hop hops.Hop) error {
	set, err := c.createNamespaces(ctx, index)
	if err != nil {
		return err
	}
	slog.Debug("the namespaces exist", "hop", index, "type", hop.Type(), "init", set.PID())
	c.sets = append(c.sets, set)
	if err := c.link(ctx, index); err != nil {
		return err
	}
	// A dummy has no servers of its own, so the next hop uses the same ones if the profile does not contain any.
	if servers := hop.CommonOptions().DNS; servers != nil {
		addresses := make([]netip.Addr, len(servers))
		for i, server := range servers {
			addresses[i] = server.Address.Addr()
		}
		c.resolvConf = dns.FormatResolvConf(addresses)
		c.localServer, c.forwarder = netip.Addr{}, netip.Addr{}
	}
	return nil
}

func (c *chain) createNamespaces(ctx context.Context, index int) (*netns.Namespace, error) {
	etcDir := c.etcDir(index)
	if err := makeDirectory(etcDir, etcMode); err != nil {
		return nil, err
	}
	settings := netns.Config{
		UserNamespace: !c.Root, EtcDir: etcDir, RuntimeDir: c.runtimeDir, Hostname: c.Config.Sandbox.Hostname,
	}
	if c.resolvConf != nil {
		settings.Files = map[string][]byte{dns.ResolvConfPath: c.resolvConf}
	}
	set, err := netns.Create(ctx, settings)
	if err != nil {
		return nil, err
	}
	c.cleanup.Add(set.Close)
	return set, nil
}

// link connects the last set of namespaces with the one before it, or with the host.
func (c *chain) link(ctx context.Context, index int) error {
	link, err := c.createLink(ctx, index)
	if err != nil {
		return err
	}
	slog.Debug("the link exists", "hop", index, "outer", link.Outer.Name, "networks", link.Networks)
	if err := c.captureLink(link, index-1, index); err != nil {
		return err
	}
	if index == 0 {
		if err := c.findAvailable(); err != nil {
			return err
		}
	}
	routes := c.routes(index)
	if server := c.forwarder; server.IsValid() {
		if own, _ := link.Network(network.VersionOf(server)); !own.Contains(server) {
			routes = append(routes, netip.PrefixFrom(server, server.BitLen())) // The user cannot know this address.
		}
	}
	return link.AddRoutes(routes...)
}

func (c *chain) createLink(ctx context.Context, index int) (network.Link, error) {
	inner := network.End{Space: c.sets[index], Name: previousName}
	switch {
	case index > 0:
		networks, err := c.pool.TakeAll(c.versions)
		if err != nil {
			return network.Link{}, err
		}
		outer := network.End{Space: c.sets[index-1], Name: nextName}
		link := network.Link{Outer: outer, Inner: inner, Networks: networks, MTU: c.mtu}
		return link, network.Connect(link, network.Filter{})
	case usesSlirp(c.Config, c.Root):
		return c.connectSlirp(ctx, inner)
	default:
		return c.host.Connect(ctx, network.FirstLink{
			Set: inner, Versions: c.versions, OutboundInterface: c.Config.Network.OutboundInterface,
		}, c.pool, c.cleanup)
	}
}

// connectSlirp connects the first set with the network of the host through a network stack in user space. The outer end
// of the resulting link is empty.
func (c *chain) connectSlirp(ctx context.Context, set network.End) (network.Link, error) {
	settings := slirp.Config{
		Backend: c.Config.Network.SlirpBackend, Programs: c.Programs, Set: set, Versions: c.versions,
		OutboundInterface: c.Config.Network.OutboundInterface, Root: c.Root, Servers: dns.ParseResolvConf(c.resolvConf),
	}
	if settings.OutboundInterface == "" {
		settings.DNS = c.localServer // Otherwise, the queries would leave the host through another interface.
	}
	if c.Config.Network.Bridge != nil {
		settings.Mark = network.BypassMark // The stack is a program of the host, whose traffic uses the bridge otherwise.
	}
	connection, err := slirp.Connect(ctx, settings, c.pool, c.cleanup)
	if err != nil {
		return network.Link{}, err
	}
	go func() {
		<-connection.Done()
		c.end(connection.Wait())
	}()
	c.relays = append(c.relays, network.Relay{Space: network.Current, PID: connection.PID()})
	if connection.DNS.IsValid() {
		c.localServer, c.forwarder = netip.Addr{}, connection.DNS
		c.resolvConf = dns.ReplaceServers(c.resolvConf, c.forwarder)
		if err := c.sets[0].ReplaceFiles(ctx, map[string][]byte{dns.ResolvConfPath: c.resolvConf}); err != nil {
			return network.Link{}, err
		}
	}
	c.mtu = connection.Link.MTU
	return connection.Link, nil
}

// findAvailable finds out which IP versions the first hop can use. With a route for IPv6, programs would try to use it,
// although the host itself cannot do so.
func (c *chain) findAvailable() error {
	c.available = []network.Version{network.IPv4}
	if !slices.Contains(c.versions, network.IPv6) {
		return nil
	}
	found, err := network.HasDefaultRoute(network.IPv6, c.Config.Network.OutboundInterface)
	if found {
		c.available = append(c.available, network.IPv6)
	}
	return err
}

// routes returns the networks that a hop can reach. The profile can restrict them for the programs of the user.
func (c *chain) routes(index int) []netip.Prefix {
	isSupported := func(route netip.Prefix) bool {
		version := network.IPv6
		if route.Addr().Is4() {
			version = network.IPv4
		}
		return slices.Contains(c.versions, version)
	}
	if restricted := c.Config.Network.Routes; restricted != nil && index == len(c.hops)-1 {
		var routes []netip.Prefix
		for _, route := range restricted {
			if isSupported(route) {
				routes = append(routes, route)
			} else {
				slog.Debug("the system does not support the IP version of a network", "network", route)
			}
		}
		return routes
	}
	routes := make([]netip.Prefix, len(c.available))
	for i, version := range c.available {
		routes[i] = network.DefaultRoute(version)
	}
	return routes
}

// addBridge connects the last hop with the host in the opposite direction, if the profile contains a bridge.
func (c *chain) addBridge(ctx context.Context) error {
	bridge := c.Config.Network.Bridge
	if bridge == nil {
		return nil
	}
	last := c.sets[len(c.sets)-1]
	settings := network.Bridge{
		Name: bridge.Name, Set: network.End{Space: last, Name: bridgeName}, Versions: c.versions, Routes: bridge.Routes,
		ReservedBypass: !bridge.DisableReservedBypass,
	}
	if bridge.EthernetBridge != nil {
		settings.Ethernet = &network.EthernetBridge{Name: bridge.EthernetBridge.Name, Devices: bridge.EthernetBridge.Devices}
	}
	link, err := c.host.AddBridge(ctx, settings, c.pool, c.cleanup)
	if err != nil {
		return err
	}
	slog.Debug("the bridge exists", "interface", link.Inner.Name, "networks", link.Networks)
	if err := c.captureLink(link, len(c.sets)-1, onHost); err != nil {
		return err
	}
	if !bridge.DHCP {
		return nil
	}
	return dhcp.Start(dhcp.Config{Link: link, DNS: dns.ParseResolvConf(c.resolvConf)}, c.cleanup)
}
