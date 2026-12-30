package netstack

import (
	"net/netip"
	"slices"

	"github.com/blechschmidt/pallium/internal/proxy"
)

// dnsPort is the port of a DNS server.
const dnsPort = 53

// Config describes the network behind a stack.
type Config struct {
	// Addresses contains the addresses of the stack, which are the gateways of the programs. The lengths of the prefixes
	// are those of the networks to which the TUN device belongs.
	Addresses []netip.Prefix
	// MTU is that of the TUN device.
	MTU uint32
	// DNS is a server that programs reach at the address of the stack with the same IP version. This is the only way to
	// use a server that merely answers the host itself. It is optional.
	DNS netip.AddrPort
	// Interface is the network interface through which the traffic leaves the host. By default, the routes of the host
	// apply.
	Interface string
	// Mark is the mark of all packets that leave the host. It requires the capability CAP_NET_ADMIN, unless it is zero.
	Mark uint32
	// Proxy connects the programs with all servers, if it is not nil.
	Proxy *proxy.Server
}

// unavailable contains the networks that no program can reach through a stack.
//
// Some of them never leave a computer. The kernel would interpret them as the host itself, so programs could reach
// services that are only meant for the host. The others require more than forwarding.
var unavailable = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // this computer
	netip.MustParsePrefix("127.0.0.0/8"),        // loopback
	netip.MustParsePrefix("224.0.0.0/4"),        // multicast
	netip.MustParsePrefix("255.255.255.255/32"), // broadcast
	netip.MustParsePrefix("::/96"),              // this computer and loopback, or an obsolete notation of IPv4 addresses
	netip.MustParsePrefix("::ffff:0:0/96"),      // the notation of IPv4 addresses for sockets
	netip.MustParsePrefix("fe80::/10"),          // link-local
	netip.MustParsePrefix("ff00::/8"),           // multicast
}

// Unavailable returns the networks that no program can reach through a stack. Other connections between a session and the
// network of the host need the same restrictions.
func Unavailable() []netip.Prefix { return slices.Clone(unavailable) }

// isAvailable says whether programs may exchange packets with an address.
func (c Config) isAvailable(address netip.Addr) bool {
	contains := func(network netip.Prefix) bool { return network.Masked().Contains(address) }
	return !slices.ContainsFunc(unavailable, contains) && !slices.ContainsFunc(c.Addresses, contains)
}

// destination returns the address at which the host reaches the destination of a packet. If there is none, it returns
// the reason.
func (c Config) destination(address netip.AddrPort) (netip.AddrPort, rejection) {
	switch {
	case c.isAvailable(address.Addr()):
		return address, accepted
	case !c.isOwn(address.Addr()):
		return netip.AddrPort{}, hostUnreachable
	case address.Port() == dnsPort && c.DNS.IsValid() && c.DNS.Addr().Is4() == address.Addr().Is4():
		return c.DNS, accepted
	default:
		return netip.AddrPort{}, refused
	}
}

// source returns the address from which a program expects an answer. It is the inverse of destination, but the zone of the
// address must be missing. The result is invalid if the program must not get the packet.
func (c Config) source(address netip.AddrPort) netip.AddrPort {
	if c.isAvailable(address.Addr()) {
		return address
	}
	if c.DNS.IsValid() && address == netip.AddrPortFrom(c.DNS.Addr().WithZone(""), c.DNS.Port()) {
		for _, own := range c.Addresses {
			if own.Addr().Is4() == address.Addr().Is4() {
				return netip.AddrPortFrom(own.Addr(), dnsPort)
			}
		}
	}
	return netip.AddrPort{}
}

// isOwn says whether the address is one of the stack.
func (c Config) isOwn(address netip.Addr) bool {
	return slices.ContainsFunc(c.Addresses, func(own netip.Prefix) bool { return own.Addr() == address })
}
