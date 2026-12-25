package config

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/jsonconf"
	"github.com/blechschmidt/pallium/internal/netaddr"
)

// Network describes how a session is connected to the network.
type Network struct {
	// Chain contains the hops in the order in which the traffic passes them on its way out. The last hop is therefore
	// the one that the visited servers see.
	Chain []hops.Hop
	// Bridge gives the host and other machines access to the chain. If it is nil, there is no bridge.
	Bridge *Bridge
	// Routes contains the networks that the applications can reach. If it is nil, they can reach all networks. An empty
	// list that is not nil means that they cannot reach any.
	Routes []netip.Prefix
	// DisableKillSwitch permits traffic to bypass a hop, for example because its connection has failed.
	DisableKillSwitch bool
	// OutboundInterface is the network interface of the host through which the first hop connects. By default, the
	// routes of the host apply.
	OutboundInterface string
	// ForceSlirp uses a user-mode network stack even if pallium has root privileges.
	ForceSlirp bool
	// SlirpBackend is the user-mode network stack that connects the session with the host without root privileges, or if
	// ForceSlirp is set.
	SlirpBackend SlirpBackend
	// PortForwarding makes ports of the session available on the host.
	PortForwarding PortForwarding
}

func readNetwork(v jsonconf.Value) (Network, error) {
	var network Network
	err := v.Object(jsonconf.Properties{
		"chain":              jsonconf.Set(&network.Chain, readChain),
		"bridge":             jsonconf.Set(&network.Bridge, jsonconf.Nullable(readBridge)),
		"routes":             jsonconf.Set(&network.Routes, jsonconf.Nullable(readRoutes)),
		"kill_switch":        jsonconf.Set(&network.DisableKillSwitch, jsonconf.Value.Not),
		"outbound_interface": jsonconf.Set(&network.OutboundInterface, jsonconf.Nullable(jsonconf.Value.NonEmptyText)),
		"force_slirp":        jsonconf.Set(&network.ForceSlirp, jsonconf.Value.Bool),
		"slirp_backend": jsonconf.Set(&network.SlirpBackend, func(v jsonconf.Value) (SlirpBackend, error) {
			text, err := v.Text()
			if err != nil {
				return "", err
			}
			return SlirpBackend(text), SlirpBackend(text).check(v.At)
		}),
		"port_forwarding": jsonconf.Set(&network.PortForwarding, readPortForwarding),
	})
	if err != nil {
		return network, err
	}
	return network.complete(v.At)
}

func readChain(v jsonconf.Value) ([]hops.Hop, error) {
	return jsonconf.List(hops.Read)(v)
}

func (n Network) complete(at jsonconf.Location) (Network, error) {
	if n.SlirpBackend == "" {
		n.SlirpBackend = SlirpEmbedded
	}
	errs := []error{
		checkRoutes(at.Property("routes"), n.Routes),
		checkInterfaceName(at.Property("outbound_interface"), n.OutboundInterface),
		n.SlirpBackend.check(at.Property("slirp_backend")),
		n.PortForwarding.check(at.Property("port_forwarding")),
	}
	n.Chain = slices.Clone(n.Chain)
	for i, hop := range n.Chain {
		var err error
		n.Chain[i], err = hops.Complete(hop, at.Property("chain").Element(i))
		errs = append(errs, err)
	}
	if n.Bridge != nil {
		errs = append(errs, n.Bridge.check(at.Property("bridge")))
	}
	return n, errors.Join(errs...)
}

// SlirpBackend is a user-mode network stack.
type SlirpBackend string

const (
	// SlirpEmbedded is the network stack that is part of pallium. This is the default.
	SlirpEmbedded SlirpBackend = "embedded"
	// SlirpExternal is an external program: slirpnetstack if it is installed, and slirp4netns otherwise.
	SlirpExternal SlirpBackend = "external"
	// SlirpNetstack is the external program slirpnetstack.
	SlirpNetstack SlirpBackend = "slirpnetstack"
	// Slirp4netns is the external program slirp4netns.
	Slirp4netns SlirpBackend = "slirp4netns"
)

func (b SlirpBackend) check(at jsonconf.Location) error {
	if !slices.Contains([]SlirpBackend{SlirpEmbedded, SlirpExternal, SlirpNetstack, Slirp4netns}, b) {
		return at.Errorf("must be %q, %q, %q or %q", SlirpEmbedded, SlirpExternal, SlirpNetstack, Slirp4netns)
	}
	return nil
}

// Bridge describes a network interface of the host that leads into the chain. It requires root privileges.
type Bridge struct {
	// Name is the name of the network interface. By default, it is generated.
	Name string
	// DHCP provides the machines at the bridge with addresses and DNS servers.
	DHCP bool
	// Routes contains the networks that the host reaches through the bridge.
	Routes []netip.Prefix
	// EthernetBridge connects the bridge to network interfaces of the host. If it is nil, there is no such connection.
	EthernetBridge *EthernetBridge
	// DisableReservedBypass also sends traffic for reserved addresses, such as 192.168.0.0/16, through the bridge.
	DisableReservedBypass bool
}

func readBridge(v jsonconf.Value) (*Bridge, error) {
	var bridge Bridge
	err := v.Object(jsonconf.Properties{
		"name":            jsonconf.Set(&bridge.Name, jsonconf.Nullable(jsonconf.Value.NonEmptyText)),
		"dhcp":            jsonconf.Set(&bridge.DHCP, jsonconf.Value.Bool),
		"routes":          jsonconf.Set(&bridge.Routes, jsonconf.Nullable(readRoutes)),
		"eth_bridge":      jsonconf.Set(&bridge.EthernetBridge, jsonconf.Nullable(readEthernetBridge)),
		"reserved_bypass": jsonconf.Set(&bridge.DisableReservedBypass, jsonconf.Value.Not),
	})
	if err != nil {
		return nil, err
	}
	return &bridge, bridge.check(v.At)
}

func (b *Bridge) check(at jsonconf.Location) error {
	var ethernetErr error
	if b.EthernetBridge != nil {
		ethernetErr = b.EthernetBridge.check(at.Property("eth_bridge"))
	}
	return errors.Join(
		checkInterfaceName(at.Property("name"), b.Name), checkRoutes(at.Property("routes"), b.Routes), ethernetErr)
}

// EthernetBridge describes an Ethernet bridge between network interfaces of the host and a [Bridge].
type EthernetBridge struct {
	// Name is the name of the network interface. By default, it is generated.
	Name string
	// Devices contains the network interfaces to connect. It is required.
	Devices []string
}

func readEthernetBridge(v jsonconf.Value) (*EthernetBridge, error) {
	var bridge EthernetBridge
	err := v.Object(jsonconf.Properties{
		"name":    jsonconf.Set(&bridge.Name, jsonconf.Nullable(jsonconf.Value.NonEmptyText)),
		"devices": jsonconf.Set(&bridge.Devices, jsonconf.List(jsonconf.Value.Text)),
	})
	if err != nil {
		return nil, err
	}
	return &bridge, bridge.check(v.At)
}

func (b *EthernetBridge) check(at jsonconf.Location) error {
	errs := []error{checkInterfaceName(at.Property("name"), b.Name)}
	if len(b.Devices) == 0 {
		errs = append(errs, at.Property("devices").Errorf("must contain at least one network interface"))
	}
	for i, device := range b.Devices {
		if err := netaddr.CheckInterfaceName(device); err != nil {
			errs = append(errs, at.Property("devices").Element(i).Errorf("%w", err))
		}
	}
	return errors.Join(errs...)
}

// PortForwarding contains the port forwardings of a session.
type PortForwarding struct {
	// Local contains the ports of the session that are available on the host.
	Local []LocalForward
}

func readPortForwarding(v jsonconf.Value) (PortForwarding, error) {
	var forwarding PortForwarding
	err := v.Object(jsonconf.Properties{
		"local": jsonconf.Set(&forwarding.Local, jsonconf.List(readLocalForward)),
	})
	return forwarding, err
}

func (p PortForwarding) check(at jsonconf.Location) error {
	errs := make([]error, len(p.Local))
	for i, forward := range p.Local {
		if err := forward.check(); err != nil {
			errs[i] = at.Property("local").Element(i).Errorf("%w", err)
		}
	}
	return errors.Join(errs...)
}

// LocalForward makes a port of the session available on the host.
type LocalForward struct {
	// Protocol is "tcp" or "udp".
	Protocol string
	// Host is the IPv4 address and the port on which the host accepts connections.
	Host netip.AddrPort
	// Guest is the IPv4 address and the port inside the session to which the connections are forwarded.
	Guest netip.AddrPort
}

// localForwardFormat describes the format that profiles use for a [LocalForward].
const localForwardFormat = "<udp|tcp>://<host_ip>:<host_port>:<guest_ip>:<guest_port>"

// String returns the port forwarding in the format that profiles use.
func (f LocalForward) String() string {
	return fmt.Sprintf("%s://%s:%s", f.Protocol, f.Host, f.Guest)
}

func readLocalForward(v jsonconf.Value) (LocalForward, error) {
	text, err := v.Text()
	if err != nil {
		return LocalForward{}, err
	}
	forward, err := parseLocalForward(text)
	if err != nil {
		return LocalForward{}, v.At.Errorf("%w", err)
	}
	return forward, nil
}

func parseLocalForward(text string) (LocalForward, error) {
	protocol, endpoints, _ := strings.Cut(text, "://")
	parts := strings.Split(endpoints, ":")
	if len(parts) != 4 {
		return LocalForward{}, fmt.Errorf("must have the format %s", localForwardFormat)
	}
	host, err := parseForwardEndpoint(parts[0], parts[1])
	if err != nil {
		return LocalForward{}, err
	}
	guest, err := parseForwardEndpoint(parts[2], parts[3])
	if err != nil {
		return LocalForward{}, err
	}
	forward := LocalForward{Protocol: strings.ToLower(protocol), Host: host, Guest: guest}
	return forward, forward.check()
}

func parseForwardEndpoint(ip, port string) (netip.AddrPort, error) {
	address, err := netaddr.ParseAddress(ip)
	if err != nil {
		return netip.AddrPort{}, err
	}
	number, err := netaddr.ParsePort(port)
	return netip.AddrPortFrom(address, number), err
}

func (f LocalForward) check() error {
	if f.Protocol != "tcp" && f.Protocol != "udp" {
		return fmt.Errorf("the protocol must be tcp or udp, not %q", f.Protocol)
	}
	for _, endpoint := range []netip.AddrPort{f.Host, f.Guest} {
		if !endpoint.Addr().Is4() || endpoint.Port() == 0 {
			return fmt.Errorf("%s is not an IPv4 address with a port", endpoint)
		}
	}
	return nil
}

// readRoutes reads a list of IP networks.
func readRoutes(v jsonconf.Value) ([]netip.Prefix, error) {
	return jsonconf.List(func(v jsonconf.Value) (netip.Prefix, error) {
		text, err := v.Text()
		if err != nil {
			return netip.Prefix{}, err
		}
		network, err := netaddr.ParseNetwork(text)
		if err != nil {
			return netip.Prefix{}, v.At.Errorf("%w", err)
		}
		return network, nil
	})(v)
}

func checkRoutes(at jsonconf.Location, routes []netip.Prefix) error {
	errs := make([]error, len(routes))
	for i, network := range routes {
		if err := netaddr.CheckNetwork(network); err != nil {
			errs[i] = at.Element(i).Errorf("%w", err)
		}
	}
	return errors.Join(errs...)
}

// checkInterfaceName returns an error if an optional interface name is invalid.
func checkInterfaceName(at jsonconf.Location, name string) error {
	if name == "" {
		return nil
	}
	if err := netaddr.CheckInterfaceName(name); err != nil {
		return at.Errorf("%w", err)
	}
	return nil
}
