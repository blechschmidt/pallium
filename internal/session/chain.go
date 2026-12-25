package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/blechschmidt/pallium/internal/dhcp"
	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// The names of the network interfaces in the namespaces of a session. Those on the host are generated.
const (
	previousName = "previous" // to the previous hop, or to the host
	nextName     = "next"     // to the next hop
	bridgeName   = "bridge"   // from the last hop to the host
)

// chain builds the namespaces of a session one after another, and connects each with the previous one.
type chain struct {
	plan
	runtimeDir string
	directory  Dir
	hops       []hops.Hop
	// end ends the session, for the given reason.
	end     context.CancelCauseFunc
	cleanup *sysutil.Cleanup

	host     *network.Host // nil without root privileges
	pool     *network.Pool
	versions []network.Version
	// sets contains the namespaces of the hops that have been connected so far.
	sets []*netns.Namespace
	// resolvConf is the content of /etc/resolv.conf for the next hop. If it is nil, there is no such file.
	resolvConf []byte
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

// connect builds the whole chain.
func (c *chain) connect(ctx context.Context) error {
	c.pool = network.NewPool()
	c.versions = network.Versions()
	var err error
	if c.resolvConf, err = hostResolvConf(); err != nil {
		return err
	}
	if c.Root {
		if c.host, err = network.OpenHost(ctx, network.Current, c.runtimeDir); err != nil {
			return err
		}
		c.cleanup.Add(c.host.Close)
	} else {
		slog.Warn("Without root privileges, the session is not connected to the network yet.")
	}
	for i, hop := range c.hops {
		if err := c.addHop(ctx, i, hop); err != nil {
			return fmt.Errorf("cannot set up hop %d (%s): %w", i, hop.Type(), err)
		}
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
	if c.Root {
		if err := c.link(ctx, index); err != nil {
			return err
		}
	}
	// A dummy has no servers of its own, so the next hop uses the same ones if the profile does not contain any.
	if servers := hop.CommonOptions().DNS; servers != nil {
		addresses := make([]netip.Addr, len(servers))
		for i, server := range servers {
			addresses[i] = server.Address.Addr()
		}
		c.resolvConf = dns.FormatResolvConf(addresses)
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
	link := network.Link{Inner: network.End{Space: c.sets[index], Name: previousName}}
	var err error
	if index == 0 {
		link, err = c.host.Connect(ctx, network.FirstLink{
			Set: link.Inner, Versions: c.versions, OutboundInterface: c.Config.Network.OutboundInterface,
		}, c.pool, c.cleanup)
	} else {
		link.Outer = network.End{Space: c.sets[index-1], Name: nextName}
		for _, version := range c.versions {
			prefix, err := c.pool.Take(version)
			if err != nil {
				return err
			}
			link.Networks = append(link.Networks, prefix)
		}
		err = network.Connect(link, network.Filter{})
	}
	if err != nil {
		return err
	}
	slog.Debug("the link exists", "hop", index, "outer", link.Outer.Name, "networks", link.Networks)
	if err := c.captureLink(ctx, link, index-1, index); err != nil {
		return err
	}
	return link.AddRoutes(c.routes(index)...)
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
	routes := make([]netip.Prefix, len(c.versions))
	for i, version := range c.versions {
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
	if c.host == nil {
		return errors.New("a bridge requires root privileges")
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
	if err := c.captureLink(ctx, link, len(c.sets)-1, onHost); err != nil {
		return err
	}
	if !bridge.DHCP {
		return nil
	}
	program, err := sysutil.LookupTool("dnsmasq", c.Programs)
	if err != nil {
		return err
	}
	server, err := dhcp.Start(ctx, last, dhcp.Config{Program: program, Link: link, DNS: dns.ParseResolvConf(c.resolvConf)}, c.cleanup)
	if err != nil {
		return err
	}
	go func() {
		<-server.Done()
		c.end(fmt.Errorf("the DHCP server is necessary for the bridge: %w", server.Wait()))
	}()
	return nil
}
