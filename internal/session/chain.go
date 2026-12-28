package session

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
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
	"github.com/blechschmidt/pallium/internal/netaddr"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/slirp"
	"github.com/blechschmidt/pallium/internal/supervisor"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/tunnel"
)

// The names of the network interfaces in the namespaces of a session. Those on the host are generated.
const (
	previousName = "previous" // to the previous hop, or to the host
	nextName     = "next"     // to the next hop
	bridgeName   = "bridge"   // from the last hop to the host
)

const (
	// usualMTU is the MTU of a link if there is no other requirement.
	usualMTU = 1500
	// minMTU is the smallest MTU of a link that supports IPv6.
	minMTU = 1280
)

// deliveryTimeout limits how long the last data of all programs can take to arrive at the end of a session.
const deliveryTimeout = 10 * time.Second

// chain builds the namespaces of a session one after another, and connects each with the previous one.
type chain struct {
	plan
	runtimeDir string
	directory  Dir
	hops       []hops.Hop
	sandbox    *sandbox.Sandbox // for the last hop
	desktop    *desktop         // for the last hop
	// end ends the session, for the given reason.
	end     context.CancelCauseFunc
	cleanup *sysutil.Cleanup
	// ask asks the user a question. It is nil if this is not possible.
	ask supervisor.Asker
	// input is the standard input for scripts. It can be nil.
	input *os.File

	host *network.Host // nil if the session does not change the network of the host
	pool *network.Pool
	// versions contains the IP versions that the system supports. Every link has a network of each.
	versions []network.Version
	// sets contains the namespaces of the hops that have been connected so far.
	sets         []*netns.Namespace
	nameServices *nameServiceGuard
	// relays contains other processes that pass on data of the session.
	relays []network.Relay

	// The following fields describe what the last hop provides for the next one. In the beginning, this is the host.

	// provided contains the IP versions of the servers that can be reached.
	provided []network.Version
	// available contains those of them that programs should use. The host may only reach its own network with the others.
	available []network.Version
	// filter says which traffic the last hop forwards.
	filter network.Filter
	// mtu is the MTU of the link. If it is zero, the default applies.
	mtu int
	// resolvConf is the content of /etc/resolv.conf. If it is nil, there is no such file.
	resolvConf []byte
	// localServer is the DNS server in resolvConf if it only answers the host itself, and there is no other one.
	localServer netip.Addr
	// ownServer contains the addresses of the DNS server that belongs to the session, if there is one. The first of them is
	// in resolvConf. The user cannot know them.
	ownServer []netip.Addr
	// tcpServers and resolver are what ownServer asks: either the servers from the profile over TCP, or the DNS server of the
	// last hop. It starts together with the next hop, and nothing has to start if both are empty.
	tcpServers []netip.AddrPort
	resolver   netip.AddrPort
	// provider is the hop whose DNS servers are in resolvConf. It is nil if they do not belong to a hop.
	provider *provider
	// withoutServers is the number of the hop because of which there is no DNS server, although the profile does not say so.
	// If there is none, it is -1.
	withoutServers int
	// noUDP says that the next hop can only use TCP.
	noUDP bool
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
	c.pool = network.NewPool(c.reservedAddresses()...)
	c.versions = network.Versions()
	c.provided, c.withoutServers = c.versions, -1
	c.nameServices = watchNameServices(nameServices, c.cleanup)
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
		explain := func(err error) error { return fmt.Errorf("cannot set up hop %d (%s): %w", i, hop.Type(), err) }
		if i == len(c.hops)-1 { // This is not a problem of the hop.
			if err := c.desktop.await(ctx); err != nil {
				return err
			}
		}
		link, err := c.addSet(ctx, i)
		if err != nil {
			return explain(err)
		}
		if i == len(c.hops)-1 {
			if err := c.connectHost(ctx); err != nil {
				return err
			}
		}
		// The programs can use the network up to their end, and what they have sent arrives before it disappears. This includes
		// what a tunnel has passed on, which has already ended then.
		c.cleanup.Add(func() error {
			err := c.sets[i].EndPrograms()
			ctx, cancel := context.WithDeadline(context.Background(), deliveryDeadline())
			defer cancel()
			network.AwaitDelivery(ctx, c.sets[i], c.relays...)
			return err
		})
		if err := c.startHop(ctx, i, hop, link); err != nil {
			return explain(err)
		}
	}
	c.warnAboutServers()
	return c.sandbox.Start(ctx, c.sets[len(c.sets)-1])
}

// warnAboutServers tells the user if programs cannot look up names, unless the profile requires this.
func (c *chain) warnAboutServers() {
	switch {
	case c.localServer.IsValid():
		slog.Warn("Programs may be unable to look up names, because the DNS server of the system only answers the system "+
			"itself. Set another one with the property \"dns\" of a hop.", "server", c.localServer)
	case c.withoutServers >= 0:
		slog.Warn("Programs are unable to look up names, because the last hop with a tunnel does not provide a DNS server. Set "+
			"one with the property \"dns\" of this hop.", "hop", c.withoutServers)
	}
}

// connectHost gives the host access to the last hop: to some ports, and to the network behind it.
func (c *chain) connectHost(ctx context.Context) error {
	if err := forward.Start(c.Config.Network.PortForwarding.Local, c.sets[len(c.sets)-1], c.cleanup); err != nil {
		return err
	}
	return c.addBridge(ctx)
}

// reservedAddresses returns the addresses that the hops need, so no link of the session must use them.
func (c *chain) reservedAddresses() []netip.Prefix {
	var addresses []netip.Prefix
	for _, hop := range c.hops {
		addresses = append(addresses, tunnel.Reserved(hop)...)
		for _, server := range hop.Servers() {
			addresses = append(addresses, prefixOf(server))
		}
		for _, server := range hop.CommonOptions().DNS {
			addresses = append(addresses, prefixOf(server.Address.Addr()))
		}
	}
	return addresses
}

// prefixOf returns the network that contains only the given address.
func prefixOf(address netip.Addr) netip.Prefix { return netip.PrefixFrom(address, address.BitLen()) }

// addSet creates the namespaces of a hop and connects them with the previous ones.
func (c *chain) addSet(ctx context.Context, index int) (network.Link, error) {
	set, err := c.createNamespaces(ctx, index)
	if err != nil {
		return network.Link{}, err
	}
	slog.Debug("the namespaces exist", "hop", index, "init", set.PID())
	c.sets = append(c.sets, set)
	link, err := c.link(ctx, index)
	if err != nil {
		return network.Link{}, err
	}
	return link, c.startServer(index)
}

// startServer starts the DNS server that belongs to the session, if the hop with the given number is the first one to use
// it.
func (c *chain) startServer(index int) error {
	if index == 0 {
		return nil
	}
	end := network.End{Space: c.sets[index-1], Name: nextName}
	tcpServers, resolver := c.tcpServers, c.resolver
	c.tcpServers, c.resolver = nil, netip.AddrPort{}
	switch {
	case len(tcpServers) > 0:
		return dns.StartTCPRelay(end, c.ownServer, c.sets[index], tcpServers, c.cleanup)
	case resolver.IsValid():
		return dns.StartRelay(end, c.ownServer, []netip.AddrPort{resolver}, c.cleanup)
	}
	return nil
}

// startHop starts what belongs to a hop, and determines what the next hop can use.
func (c *chain) startHop(ctx context.Context, index int, hop hops.Hop, link network.Link) error {
	options, killSwitch := hop.CommonOptions(), !c.Config.Network.DisableKillSwitch
	quiet := c.Quiet
	if options.Quiet != nil {
		quiet = *options.Quiet
	}
	p := &provider{hop: index, ownServer: c.ownServer}
	t, err := tunnel.Start(ctx, hop, tunnel.Config{
		Index: index, Via: c.via(index), Set: c.sets[index],
		Uplink: tunnel.Uplink{
			Link: link, Provided: c.provided, Available: c.available, NoUDP: c.noUDP, DNS: dns.ParseResolvConf(c.resolvConf),
			FollowServers: c.provider.follow,
		},
		Next: nextName, Versions: c.versions, KillSwitch: killSwitch,
		Root: c.Root, Quiet: quiet, Programs: c.programs(), TorDirectory: string(c.TorDirectory), User: c.User,
		TrustedFiles: c.TrustedFiles, Ask: c.ask, Input: c.input,
		ChangeServers: p.change,
	}, c.pool, c.cleanup)
	if err != nil {
		return err
	}
	c.filter = network.Filter{}
	bypassed := false // whether traffic for which the tunnel is not responsible uses the previous hop
	if t != nil {
		slog.Debug("the tunnel exists", "hop", index, "interface", t.Device)
		c.relays = append(c.relays, t.Relays...)
		if c.CaptureDir != "" {
			if err := c.capture(index, network.End{Space: c.sets[index], Name: t.Device}); err != nil {
				return err
			}
		}
		c.filter.KillSwitch, c.filter.Restricted = previousName, t.Reach.Restricted(c.versions, killSwitch)
		bypassed = !killSwitch && len(t.Reach.Internet) == 0
		c.enter(t, bypassed)
		// No link of the session may hide what is behind the tunnel.
		if err := c.sets[index].Do(c.pool.AvoidUsed); err != nil {
			return err
		}
		for _, server := range t.DNS {
			c.pool.Avoid(prefixOf(server))
		}
	}
	switch {
	case options.DNS != nil:
		c.chooseServers(options.DNS, link)
	case t == nil: // A dummy has no servers of its own, so the next hop uses the same ones.
		return nil
	case t.Resolver.IsValid():
		c.resolver = t.Resolver
		c.useOwnServer(link)
	default:
		servers := p.usable(t.Servers)
		if len(servers.DNS) == 0 && bypassed {
			return nil // The servers of the previous hop still work.
		}
		c.setServers(servers.DNS)
		c.resolvConf, c.provider = formatServers(servers), p
		if len(servers.DNS) == 0 {
			c.withoutServers = index
		}
	}
	if t != nil && t.Resolver.IsValid() {
		c.filter.DNS = c.ownServer
	}
	return nil
}

// enter makes the next hop use a tunnel, either for everything or in addition to what it could reach without the tunnel.
func (c *chain) enter(t *tunnel.Tunnel, bypassed bool) {
	// IPv6 requires links with at least this MTU. If a packet is too large for the tunnel, the kernel tells the sender.
	mtu := max(t.MTU, minMTU)
	if !bypassed {
		c.provided, c.available, c.noUDP, c.mtu = t.Reach.Versions, t.Reach.Versions, t.NoUDP, mtu
		return
	}
	add := func(versions []network.Version) []network.Version {
		return slices.DeleteFunc(slices.Clone(c.versions), func(version network.Version) bool {
			return !slices.Contains(versions, version) && !slices.Contains(t.Reach.Versions, version)
		})
	}
	c.provided, c.available = add(c.provided), add(c.available)
	c.mtu = min(cmp.Or(c.mtu, usualMTU), mtu)
}

// via describes what the connections of a hop have to use. The result is empty if there is no such requirement.
func (c *chain) via(index int) string {
	switch {
	case index > 0:
		return "the previous hop"
	case c.Config.Network.OutboundInterface != "":
		return "the network interface " + c.Config.Network.OutboundInterface
	default:
		return ""
	}
}

// setServers makes the next hop use the given DNS servers, none of which belongs to the session.
func (c *chain) setServers(servers []netip.Addr) {
	c.resolvConf = dns.FormatResolvConf(servers)
	c.localServer, c.ownServer, c.provider, c.withoutServers = netip.Addr{}, nil, nil, -1
}

// useOwnServer makes the next hop use a DNS server that belongs to the session, and the other given ones. It has the
// addresses of the inner end of the link of the current hop.
func (c *chain) useOwnServer(link network.Link, others ...netip.Addr) {
	var own []netip.Addr
	for _, address := range link.InnerAddresses() {
		own = append(own, address.Addr())
	}
	c.setServers(append(own[:1:1], others...))
	c.ownServer = own
}

// chooseServers makes the next hop use the DNS servers from the profile. If the profile requires TCP for some of them, or
// if only TCP works, there is an additional server, which asks these ones.
func (c *chain) chooseServers(servers []hops.DNSServer, link network.Link) {
	var addresses []netip.Addr
	for _, server := range servers {
		if server.TCP || c.noUDP {
			c.tcpServers = append(c.tcpServers, server.Address)
		} else {
			addresses = append(addresses, server.Address.Addr())
		}
	}
	if len(c.tcpServers) > 0 {
		c.useOwnServer(link, addresses...)
	} else {
		c.setServers(addresses)
	}
}

func (c *chain) createNamespaces(ctx context.Context, index int) (*netns.Namespace, error) {
	etcDir := c.etcDir(index)
	if err := makeDirectory(etcDir, etcMode); err != nil {
		return nil, err
	}
	settings := netns.Config{
		UserNamespace: !c.Root, EtcDir: etcDir, RuntimeDir: c.runtimeDir, Hostname: c.Config.Sandbox.Hostname,
	}
	isLast := index == len(c.hops)-1
	// The rules of a sandbox require that the file exists, although the DNS servers can be unknown until a hop provides some.
	if c.resolvConf != nil || isLast && sandbox.RestrictsFiles(c.Config.Sandbox) {
		settings.Files = resolvConfFile(c.resolvConf)
	}
	if isLast {
		c.sandbox.Configure(&settings)
		settings.Mounts = append(settings.Mounts, c.desktop.mounts()...)
	}
	set, err := netns.Create(ctx, settings)
	if err != nil {
		return nil, err
	}
	c.cleanup.Add(set.Close)
	if c.provider != nil {
		if err := c.provider.addUser(ctx, set); err != nil {
			return nil, err
		}
	}
	if err := c.nameServices.hideFrom(ctx, set); err != nil {
		return nil, err
	}
	if isLast {
		return set, c.sandbox.Complete(ctx, set)
	}
	return set, nil
}

// link connects the last set of namespaces with the one before it, or with the host.
func (c *chain) link(ctx context.Context, index int) (network.Link, error) {
	link, err := c.createLink(ctx, index)
	if err != nil {
		return link, err
	}
	slog.Debug("the link exists", "hop", index, "outer", link.Outer.Name, "networks", link.Networks)
	if err := c.captureLink(link, index-1, index); err != nil {
		return link, err
	}
	if index == 0 {
		if err := c.findAvailable(); err != nil {
			return link, err
		}
	}
	routes, err := c.routes(index)
	if err != nil {
		return link, err
	}
	if len(c.ownServer) > 0 {
		server := c.ownServer[0]
		if own, _ := link.Network(network.VersionOf(server)); !own.Contains(server) {
			routes = append(routes, prefixOf(server)) // The user cannot know this address.
		}
	}
	return link, link.AddRoutes(routes...)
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
		return link, network.Connect(link, c.filter)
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
		Backend: c.Config.Network.SlirpBackend, Programs: c.programs(), Set: set, Versions: c.versions,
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
	c.relays = append(c.relays, network.RelayOf(network.Current, connection.PID()))
	if connection.DNS.IsValid() {
		c.localServer, c.ownServer = netip.Addr{}, []netip.Addr{connection.DNS}
		c.resolvConf = dns.ReplaceServers(c.resolvConf, connection.DNS)
		if err := c.sets[0].ReplaceFiles(ctx, resolvConfFile(c.resolvConf)); err != nil {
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
func (c *chain) routes(index int) ([]netip.Prefix, error) {
	provided, available := network.DefaultRoutes(c.provided), network.DefaultRoutes(c.available)
	if restricted := c.Config.Network.Routes; restricted != nil && index == len(c.hops)-1 {
		return netaddr.Intersect(provided, restricted), nil
	}
	var required []netip.Prefix
	for _, server := range c.hops[index].Servers() {
		if !slices.Contains(c.provided, network.VersionOf(server)) {
			return nil, fmt.Errorf("cannot connect to %s, because the previous hop does not support %v", server, network.VersionOf(server))
		}
		required = append(required, prefixOf(server))
	}
	if len(required) > 0 && !c.Config.Network.DisableKillSwitch {
		return netaddr.Intersect(provided, required), nil // Nothing can bypass the tunnel of the hop.
	}
	return netaddr.Minimize(append(available, required...)), nil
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
