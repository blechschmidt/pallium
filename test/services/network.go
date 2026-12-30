package services

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Addresses are the addresses of a machine. They are taken from the ranges that are reserved for documentation.
type Addresses struct {
	IPv4 netip.Addr `json:"ipv4"`
	IPv6 netip.Addr `json:"ipv6"`
}

func newAddresses(ipv4, ipv6 string) Addresses {
	return Addresses{netip.MustParseAddr(ipv4), netip.MustParseAddr(ipv6)}
}

// All returns both addresses.
func (a Addresses) All() []netip.Addr { return []netip.Addr{a.IPv4, a.IPv6} }

// firstAddresses returns the addresses with which computers begin in two networks.
func firstAddresses(network, network6 netip.Prefix) Addresses {
	return Addresses{network.Masked().Addr().Next(), network6.Masked().Addr().Next()}
}

// Contains reports whether the text is one of the addresses, for example an answer of the web server.
func (a Addresses) Contains(text string) bool {
	address, err := netip.ParseAddr(text)
	return err == nil && slices.Contains(a.All(), address)
}

// An ethernet is a local network of the lab.
type ethernet struct {
	// bridge is the network interface of the router that belongs to the network.
	bridge string
	// router is the default gateway of the network. It is empty if the network is not used for the internet protocol.
	router Addresses
}

const (
	ipv4Bits = 24 // length of the network prefixes
	ipv6Bits = 64
)

// prefixes returns the addresses that belong to the network.
func (e ethernet) prefixes() (network, network6 netip.Prefix) {
	return netip.PrefixFrom(e.router.IPv4, ipv4Bits).Masked(), netip.PrefixFrom(e.router.IPv6, ipv6Bits).Masked()
}

// The networks of the lab. The router connects them with each other.
var (
	homeNetwork   = ethernet{"home", newAddresses("203.0.113.1", "2001:db8:203::1")}
	dslNetwork    = ethernet{bridge: "dsl"} // only for PPPoE
	serverNetwork = ethernet{"servers", newAddresses("198.51.100.1", "2001:db8:198::1")}
	targetNetwork = ethernet{"targets", newAddresses("192.0.2.1", "2001:db8:192::1")}
)

// The names of the servers.
const (
	socksName       = "socks.test"
	httpProxyName   = "http-proxy.test"
	sshName         = "ssh.test"
	openVPNName     = "openvpn.test"
	wireGuardName   = "wireguard.test"
	openConnectName = "openconnect.test"
)

// The addresses in the lab. All servers have their own, so that the address that the web server sees shows which way a
// connection has taken.
var (
	// clientAddresses belong to the machine on which pallium runs. The other machines at home have the following ones.
	clientAddresses = newAddresses("203.0.113.10", "2001:db8:203::10")

	webAddresses = newAddresses("192.0.2.80", "2001:db8:192::80")
	// publicResolver has the addresses of a well-known DNS server, which many users enter in their profiles. In the lab,
	// they belong to the same machine as the web server.
	publicResolver = newAddresses("1.1.1.1", "2606:4700:4700::1111")

	socksAddresses       = newAddresses("198.51.100.10", "2001:db8:198::10")
	httpProxyAddresses   = newAddresses("198.51.100.20", "2001:db8:198::20")
	sshAddresses         = newAddresses("198.51.100.30", "2001:db8:198::30")
	openVPNAddresses     = newAddresses("198.51.100.40", "2001:db8:198::40")
	wireGuardAddresses   = newAddresses("198.51.100.50", "2001:db8:198::50")
	openConnectAddresses = newAddresses("198.51.100.60", "2001:db8:198::60")
	torAddresses         = []Addresses{
		newAddresses("198.51.100.71", "2001:db8:198::71"), // directory authorities
		newAddresses("198.51.100.72", "2001:db8:198::72"),
		newAddresses("198.51.100.73", "2001:db8:198::73"),
		newAddresses("198.51.100.74", "2001:db8:198::74"), // relays
		newAddresses("198.51.100.75", "2001:db8:198::75"),
		torExitAddresses,
	}
	torExitAddresses  = newAddresses("198.51.100.76", "2001:db8:198::76")
	torOnionAddresses = newAddresses("198.51.100.77", "2001:db8:198::77")
	peerAddresses     = newAddresses("198.51.100.90", "2001:db8:198::90")
)

// setUpRouter turns a machine into the one that connects the networks. It stands for the internet and the provider of
// the client.
func setUpRouter(router *Machine) error {
	err := router.Do(func() error {
		for i, network := range []ethernet{homeNetwork, dslNetwork, serverNetwork, targetNetwork} {
			attributes := newLinkAttributes(network.bridge)
			// Without a fixed address, the address of the bridge can change whenever a machine is connected to it. The
			// other machines would lose their connections.
			attributes.HardwareAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, byte(i + 1)}
			if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: attributes}); err != nil {
				return fmt.Errorf("cannot create the bridge %s: %w", network.bridge, err)
			}
			if err := configureInterface(network.bridge, network.router); err != nil {
				return err
			}
		}
		for _, address := range publicResolver.All() {
			destination := netip.PrefixFrom(address, address.BitLen())
			if err := addRoute(destination, sameFamily(webAddresses, address)); err != nil {
				return err
			}
		}
		return enableForwarding()
	})
	if err != nil {
		return fmt.Errorf("cannot set up the router: %w", err)
	}
	return nil
}

func newLinkAttributes(name string) netlink.LinkAttrs {
	attributes := netlink.NewLinkAttrs()
	attributes.Name = name
	return attributes
}

// connect adds a network interface to a machine and connects it to a network. The other end belongs to the router and
// has the name peer. If there are addresses, the router becomes the default gateway.
func connect(m, router *Machine, name, peer string, network ethernet, addresses ...Addresses) error {
	// Both ends are created on the machines, so that the system never sees them. Before version 6.15, the kernel would also reject a
	// name that exists in the namespace of the caller. Some distributions have an interface eth0.
	err := m.Do(func() error {
		return netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: newLinkAttributes(name), PeerName: peer, PeerNamespace: netlink.NsFd(router.namespaces[0].Fd()),
		})
	})
	if err != nil {
		return fmt.Errorf("cannot connect %s with %s: %w", m.Name, network.bridge, err)
	}
	err = router.Do(func() error {
		link, err := netlink.LinkByName(peer)
		if err != nil {
			return err
		}
		bridge, err := netlink.LinkByName(network.bridge)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetMaster(link, bridge); err != nil {
			return err
		}
		return configureInterface(peer)
	})
	if err != nil {
		return fmt.Errorf("cannot connect the router with %s: %w", m.Name, err)
	}
	err = m.Do(func() error {
		if err := configureInterface(name, addresses...); err != nil || len(addresses) == 0 {
			return err
		}
		for _, gateway := range network.router.All() {
			if err := addRoute(netip.Prefix{}, gateway); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("cannot set up the network of %s: %w", m.Name, err)
	}
	if len(addresses) > 0 {
		m.Addresses = addresses[0]
	}
	return nil
}

// configureInterface adds addresses to an interface of the current network namespace and activates it.
func configureInterface(name string, addresses ...Addresses) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("cannot find the interface %s: %w", name, err)
	}
	// Without this, the kernel uses a new IPv6 address only after it has searched for other computers with the same one.
	if err := writeSysctl("net/ipv6/conf/"+name+"/accept_dad", "0"); err != nil {
		return err
	}
	for _, pair := range addresses {
		for _, address := range pair.All() {
			if address.IsValid() {
				if err := addAddress(link, netip.PrefixFrom(address, prefixLength(address))); err != nil {
					return err
				}
			}
		}
	}
	return setUp(name)
}

func prefixLength(address netip.Addr) int {
	if address.Is4() {
		return ipv4Bits
	}
	return ipv6Bits
}

// addAddress adds an address, which can be used immediately, to an interface of the current network namespace.
func addAddress(link netlink.Link, address netip.Prefix) error {
	err := netlink.AddrAdd(link, &netlink.Addr{IPNet: toIPNet(address), Flags: unix.IFA_F_NODAD})
	if err != nil {
		return fmt.Errorf("cannot add the address %s to %s: %w", address, link.Attrs().Name, err)
	}
	return nil
}

// addLocalAddresses adds addresses to the current network namespace that belong to none of its networks.
func addLocalAddresses(addresses Addresses) error {
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return err
	}
	for _, address := range addresses.All() {
		if err := addAddress(loopback, netip.PrefixFrom(address, address.BitLen())); err != nil {
			return err
		}
	}
	return nil
}

// useDNS makes the programs on the machine use a DNS server.
func (m *Machine) useDNS(server Addresses) error {
	return m.writeEtc("resolv.conf", fmt.Sprintf("nameserver %s\nnameserver %s\n", server.IPv4, server.IPv6), 0o644)
}

// addRoute adds a route in the current network namespace. The default route has an invalid destination.
func addRoute(destination netip.Prefix, gateway netip.Addr) error {
	route := &netlink.Route{Gw: gateway.AsSlice()}
	if destination.IsValid() {
		route.Dst = toIPNet(destination)
	}
	if err := netlink.RouteAdd(route); err != nil {
		return fmt.Errorf("cannot add a route through %s: %w", gateway, err)
	}
	return nil
}

func toIPNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())}
}

// sameFamily returns the address that has the same version of the internet protocol as another one.
func sameFamily(addresses Addresses, other netip.Addr) netip.Addr {
	if other.Is4() {
		return addresses.IPv4
	}
	return addresses.IPv6
}

// enableForwarding makes a router of the current network namespace.
func enableForwarding() error {
	for _, name := range []string{"net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"} {
		if err := writeSysctl(name, "1"); err != nil {
			return err
		}
	}
	return nil
}

// masquerade makes a machine forward the packets of a VPN with its own address.
func (m *Machine) masquerade(ctx context.Context) error {
	if err := m.Do(enableForwarding); err != nil {
		return err
	}
	_, err := m.run(ctx, `table inet lab {
	chain postrouting {
		type nat hook postrouting priority srcnat
		oifname "eth0" masquerade
	}
}
`, "nft", "--file", "-")
	return err
}
