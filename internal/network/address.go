package network

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netaddr"
)

// Version is a version of the Internet Protocol.
type Version int

const (
	IPv4 Version = 4
	IPv6 Version = 6
)

// String returns the name of the version, such as IPv4.
func (v Version) String() string { return fmt.Sprintf("IPv%d", int(v)) }

func (v Version) family() int {
	if v == IPv4 {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

// DefaultRoute returns the network that contains all addresses.
func DefaultRoute(version Version) netip.Prefix {
	if version == IPv4 {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
}

// DefaultRoutes returns the networks that contain all addresses of the given IP versions.
func DefaultRoutes(versions []Version) []netip.Prefix {
	routes := make([]netip.Prefix, len(versions))
	for i, version := range versions {
		routes[i] = DefaultRoute(version)
	}
	return routes
}

// VersionOf returns the version to which an address belongs.
func VersionOf(address netip.Addr) Version {
	if address.Is4() {
		return IPv4
	}
	return IPv6
}

// Versions returns the IP versions that the kernel supports.
func Versions() []Version {
	if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil {
		return []Version{IPv4}
	}
	return []Version{IPv4, IPv6}
}

// distant contains an address in the internet for each version, namely that of a root server of the DNS. Nothing is sent
// to it.
var distant = map[Version]netip.Addr{
	IPv4: netip.MustParseAddr("198.41.0.4"), IPv6: netip.MustParseAddr("2001:503:ba3e::2:30"),
}

// HasDefaultRoute says whether the network namespace of the calling thread has a route to the internet for an IP version. If
// the name of an interface is not empty, the route has to lead through it. The result does not say whether the internet
// is reachable.
func HasDefaultRoute(version Version, name string) (bool, error) {
	found := false
	err := withNetlink(func(handle *netlink.Handle) error {
		route, err := defaultRoute(handle, version, name)
		found = route != nil
		return err
	})
	return found, err
}

// defaultRoute returns the route to the internet for an IP version, or nil if there is none. If the name of an interface
// is not empty, only those through this interface count.
func defaultRoute(handle *netlink.Handle, version Version, name string) (*netlink.Route, error) {
	// In contrast to a search in the main table, this considers all rules, for example those of a VPN.
	routes, err := handle.RouteGetWithOptions(distant[version].AsSlice(), &netlink.RouteGetOptions{Oif: name})
	var errno unix.Errno
	switch {
	case errors.As(err, &errno): // There is no route, or the route rejects packets.
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("cannot determine the route to the internet: %w", err)
	case len(routes) == 0 || routes[0].Type != unix.RTN_UNICAST:
		return nil, nil
	}
	return &routes[0], nil
}

// spaces contains the networks from which the links get theirs, in the order of preference.
//
// The first ones are arbitrary parts of the space for private networks. A common choice like 10.0.0.0/24 is free now in
// many cases, but will be in use as soon as a VPN is connected. The last ones are reserved for benchmarks. They help if
// somebody has routes for all private networks, as it is usual in a company.
var spaces = map[Version]struct {
	bits   int // length of the prefix of a link
	blocks []netip.Prefix
}{
	IPv4: {28, []netip.Prefix{
		netip.MustParsePrefix("10.112.108.0/22"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
	}},
	IPv6: {64, []netip.Prefix{
		netip.MustParsePrefix("fd70:616c:6c69::/48"), netip.MustParsePrefix("fd00::/8"), netip.MustParsePrefix("2001:2::/48"),
	}},
}

// Pool chooses networks for the links of a session that are not in use yet. It must not be used concurrently.
type Pool struct {
	used []netip.Prefix
}

// shortestPrefix is the shortest prefix of a network that counts as in use. Shorter ones are default routes in disguise. For
// example, VPN clients often use 0.0.0.0/1 and 128.0.0.0/1.
const shortestPrefix = 8

// NewPool returns a pool that avoids the given networks. They should contain the addresses that the hops need, such as
// those of proxies and DNS servers. A [Host] adds the networks of the host.
func NewPool(used ...netip.Prefix) *Pool {
	p := new(Pool)
	p.Avoid(used...)
	return p
}

// Avoid makes the pool avoid further networks, except for those that are too large or not valid.
func (p *Pool) Avoid(networks ...netip.Prefix) {
	relevant := slices.DeleteFunc(slices.Clone(networks), func(network netip.Prefix) bool { return network.Bits() < shortestPrefix })
	p.used = append(p.used, netaddr.Minimize(relevant)...)
}

// AvoidUsed makes the pool avoid the networks that are in use in the network namespace of the calling thread.
func (p *Pool) AvoidUsed() error {
	return withNetlink(func(handle *netlink.Handle) error {
		used, err := usedNetworks(handle)
		p.Avoid(used...)
		return err
	})
}

// Take returns a network that does not overlap with any other one, and never returns it again.
func (p *Pool) Take(version Version) (netip.Prefix, error) {
	space := spaces[version]
	for _, block := range space.blocks {
		for candidate := netip.PrefixFrom(block.Addr(), space.bits); block.Contains(candidate.Addr()); {
			i := slices.IndexFunc(p.used, candidate.Overlaps)
			if i < 0 {
				p.used = append(p.used, candidate)
				return candidate, nil
			}
			// Continue after the end of both. One of them contains the other one.
			end := netaddr.Last(candidate)
			if used := netaddr.Last(p.used[i]); used.Compare(end) > 0 {
				end = used
			}
			candidate = netip.PrefixFrom(end.Next(), space.bits) // It is invalid after the last address.
		}
	}
	return netip.Prefix{}, fmt.Errorf("all private IPv%d networks are already in use", version)
}

// TakeAll returns a network for each of the given IP versions.
func (p *Pool) TakeAll(versions []Version) ([]netip.Prefix, error) {
	var networks []netip.Prefix
	for _, version := range versions {
		network, err := p.Take(version)
		if err != nil {
			return nil, err
		}
		networks = append(networks, network)
	}
	return networks, nil
}

// usedNetworks returns the networks for which the network namespace of the calling thread has an address or a route. The
// network of a default route can be invalid.
func usedNetworks(handle *netlink.Handle) ([]netip.Prefix, error) {
	var networks []netip.Prefix
	addresses, err := consistently(func() ([]netlink.Addr, error) { return handle.AddrList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return nil, fmt.Errorf("cannot list the addresses: %w", err)
	}
	for _, address := range addresses {
		networks = append(networks, prefixOf(address.IPNet).Masked())
	}
	for _, version := range []Version{IPv4, IPv6} {
		routes, err := listRoutes(handle, version, unix.RT_TABLE_UNSPEC)
		if err != nil {
			return nil, err
		}
		for _, route := range routes {
			networks = append(networks, prefixOf(route.Dst))
		}
	}
	return networks, nil
}

// listRoutes returns the routes in a table, or in all tables if it is [unix.RT_TABLE_UNSPEC].
func listRoutes(handle *netlink.Handle, version Version, table int) ([]netlink.Route, error) {
	routes, err := consistently(func() ([]netlink.Route, error) {
		return handle.RouteListFiltered(version.family(), &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	})
	if err != nil {
		return nil, fmt.Errorf("cannot list the IPv%d routes: %w", version, err)
	}
	return routes, nil
}

// maxAttempts limits how often a list is requested again because it has changed in the meantime.
const maxAttempts = 10

// consistently calls a function that lists something until nothing has changed during the call. If the system changes all
// the time, it returns what the last call has found.
func consistently[T any](list func() ([]T, error)) ([]T, error) {
	for attempt := 1; ; attempt++ {
		result, err := list()
		if err == nil || errors.Is(err, netlink.ErrDumpInterrupted) && attempt == maxAttempts {
			return result, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			return nil, err
		}
	}
}

// prefixOf converts a network. The result is invalid if there is none.
func prefixOf(network *net.IPNet) netip.Prefix {
	if network == nil {
		return netip.Prefix{}
	}
	address, _ := netip.AddrFromSlice(network.IP)
	bits, _ := network.Mask.Size()
	return netip.PrefixFrom(address.Unmap(), bits)
}

// ipNet converts an address and the length of its prefix.
func ipNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}
