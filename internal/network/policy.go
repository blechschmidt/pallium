package network

import (
	"fmt"
	"math"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netaddr"
)

const (
	// protocol identifies routes and routing rules of pallium, like those of other programs in
	// /etc/iproute2/rt_protos. The number is arbitrary.
	protocol = 112

	// firstTable is the preferred number for a routing table. It consists of the letters "plm".
	firstTable = 0x706c6d

	// BypassMark marks the packets of a program that must not use a [Bridge]. Any mark has this effect. This one differs
	// from that for packets that have to use it. It is also the mark for [Link.KeepRoutes].
	BypassMark = firstTable - 1
)

// unusedTable returns the number of a routing table that does not exist in any IP version. It is also suitable as a mark,
// because there are no rules for this mark.
func unusedTable(handle *netlink.Handle) (int, error) {
	used := make(map[int]bool)
	for _, version := range Versions() {
		rules, err := listRules(handle, version)
		if err != nil {
			return 0, err
		}
		for _, rule := range rules {
			used[rule.Table], used[int(rule.Mark)] = true, true
		}
		routes, err := listRoutes(handle, version, unix.RT_TABLE_UNSPEC)
		if err != nil {
			return 0, err
		}
		for _, route := range routes {
			used[route.Table] = true
		}
	}
	table := firstTable
	for used[table] {
		table++
	}
	return table, nil
}

func listRules(handle *netlink.Handle, version Version) ([]netlink.Rule, error) {
	rules, err := consistently(func() ([]netlink.Rule, error) { return handle.RuleList(version.family()) })
	if err != nil {
		return nil, fmt.Errorf("cannot list the IPv%d routing rules: %w", version, err)
	}
	return rules, nil
}

// fallback is the priority of a routing rule that applies only if there is no route in the tables that always exist. The
// last one of them has the priority 32767.
const fallback = 32768

// loopback is the interface that routing rules use for the packets of local programs.
const loopback = "lo"

// addRule adds a routing rule. By default, it has priority over all existing ones except for that for local addresses.
func addRule(handle *netlink.Handle, version Version, rule *netlink.Rule) error {
	rule.Family, rule.Protocol = version.family(), protocol
	if err := handle.RuleAdd(rule); err != nil {
		return fmt.Errorf("cannot add an IPv%d routing rule: %w", version, err)
	}
	return nil
}

// routeThrough lets the packets that arrive on an interface leave only through another one. They use a table with those
// routes of the main table that lead there.
func routeThrough(handle *netlink.Handle, incoming, outgoing string, versions []Version) error {
	link, err := getLink(handle, outgoing)
	if err != nil {
		return err
	}
	table, err := unusedTable(handle)
	if err != nil {
		return err
	}
	for _, version := range versions {
		rule := netlink.NewRule()
		// In contrast to a mark, the kernel also considers the interface when it checks whether the answers arrive on the
		// interface that it would use itself.
		rule.IifName, rule.Table = incoming, table
		if err := addRule(handle, version, rule); err != nil {
			return err
		}
		if err := copyRoutes(handle, version, link, table); err != nil {
			return err
		}
		// Without this, packets could use another interface.
		if err := addUnreachableRoute(handle, version, table); err != nil {
			return err
		}
	}
	return nil
}

// copyRoutes adds copies of the routes in the main table that lead through an interface to another table.
func copyRoutes(handle *netlink.Handle, version Version, device netlink.Link, table int) error {
	routes, err := listRoutes(handle, version, unix.RT_TABLE_MAIN)
	if err != nil {
		return err
	}
	for _, route := range routesThrough(routes, device.Attrs().Index) {
		route.Table, route.Protocol = table, protocol
		if err := handle.RouteAdd(&route); err != nil {
			return fmt.Errorf("cannot copy the route to %s through the interface %s: %w", route.Dst, device.Attrs().Name, err)
		}
	}
	return nil
}

// RouteFrom makes the packets that arrive on another interface leave through this end, which is the device of a tunnel to
// the given networks. The other interface does not have to exist yet.
//
// Packets for other networks are rejected if they have one of the restricted IP versions. This also applies to all packets
// of these versions as soon as the device does not exist any more. Those of the other versions use the same routes as the
// programs in the namespace then.
func (e End) RouteFrom(incoming string, networks []netip.Prefix, restricted []Version) error {
	return e.withLink(func(handle *netlink.Handle, device netlink.Link) error {
		table, err := unusedTable(handle)
		if err != nil {
			return err
		}
		for _, network := range netaddr.Minimize(networks) {
			if err := handle.RouteAdd(&netlink.Route{
				LinkIndex: device.Attrs().Index, Dst: ipNet(network), Table: table, Protocol: protocol,
			}); err != nil {
				return fmt.Errorf("cannot add a route to %s through the interface %s: %w", network, e.Name, err)
			}
		}
		for _, version := range Versions() {
			if slices.Contains(restricted, version) {
				if err := addUnreachableRoute(handle, version, table); err != nil {
					return err
				}
			}
			rule := netlink.NewRule()
			rule.IifName, rule.Table = incoming, table // The reason for the interface is the same as in routeThrough.
			if err := addRule(handle, version, rule); err != nil {
				return err
			}
		}
		return nil
	})
}

// KeptRoutes are the routes through a link that some packets use, even if there are others. See [Link.KeepRoutes].
type KeptRoutes struct {
	inner   End
	table   int
	servers []netip.Addr // those to which they apply
}

// KeepRoutes makes some packets of the programs in the inner namespace leave through the link, even if there are other routes
// later, such as those of a VPN: packets with [BypassMark], and packets to the given servers. It does not affect the packets
// that the namespace forwards.
func (l Link) KeepRoutes(servers ...netip.Addr) (*KeptRoutes, error) {
	kept := &KeptRoutes{inner: l.Inner}
	err := l.Inner.withLink(func(handle *netlink.Handle, link netlink.Link) (err error) {
		if kept.table, err = unusedTable(handle); err != nil {
			return err
		}
		for _, version := range Versions() {
			if err := copyRoutes(handle, version, link, kept.table); err != nil {
				return err
			}
			rule := netlink.NewRule()
			rule.Mark, rule.Table = BypassMark, kept.table
			if err := addRule(handle, version, rule); err != nil {
				return err
			}
		}
		if err := kept.add(handle, servers); err != nil {
			return err
		}
		// The answers have no mark. In its strict mode, the reverse path filter would discard those for which the other routes lead
		// somewhere else.
		return writeIfPresent("net/ipv4/conf/"+l.Inner.Name+"/rp_filter", "2")
	})
	return kept, err
}

// Add makes packets to further servers use the routes, too.
func (k *KeptRoutes) Add(servers ...netip.Addr) error {
	return k.inner.withLink(func(handle *netlink.Handle, _ netlink.Link) error { return k.add(handle, servers) })
}

func (k *KeptRoutes) add(handle *netlink.Handle, servers []netip.Addr) error {
	for _, server := range servers {
		version := VersionOf(server)
		if slices.Contains(k.servers, server) || !slices.Contains(Versions(), version) {
			continue
		}
		rule := netlink.NewRule()
		rule.IifName, rule.Dst, rule.Table = loopback, ipNet(netip.PrefixFrom(server, server.BitLen())), k.table
		if err := addRule(handle, version, rule); err != nil {
			return err
		}
		k.servers = append(k.servers, server)
	}
	return nil
}

// YieldRoutes takes the routes to other networks from the inner end. A program can then set the default routes itself. If it
// saw others, it would possibly leave them alone.
//
// If the link is a fallback, it is still used for everything for which there is no other route.
func (l Link) YieldRoutes(isFallback bool) error {
	return l.Inner.withLink(func(handle *netlink.Handle, link netlink.Link) error {
		table, err := unusedTable(handle)
		if err != nil {
			return err
		}
		for _, version := range Versions() {
			routes, err := listRoutes(handle, version, unix.RT_TABLE_MAIN)
			if err != nil {
				return err
			}
			routes = slices.DeleteFunc(routesThrough(routes, link.Attrs().Index), func(route netlink.Route) bool { return route.Gw == nil })
			for _, route := range routes {
				if err := handle.RouteDel(&route); err != nil {
					return fmt.Errorf("cannot remove the route to %s through the interface %s: %w", route.Dst, l.Inner.Name, err)
				}
			}
			if !isFallback || len(routes) == 0 {
				continue
			}
			for _, route := range routes {
				route.Table = table
				if err := handle.RouteAdd(&route); err != nil {
					return fmt.Errorf("cannot keep the route to %s through the interface %s: %w", route.Dst, l.Inner.Name, err)
				}
			}
			rule := netlink.NewRule()
			rule.Priority, rule.Table = fallback, table
			if err := addRule(handle, version, rule); err != nil {
				return err
			}
		}
		return nil
	})
}

// addUnreachableRoute makes the kernel reject packets for which a table has no other route. Otherwise, it would continue
// with the next table.
func addUnreachableRoute(handle *netlink.Handle, version Version, table int) error {
	if err := handle.RouteAdd(&netlink.Route{
		Family: version.family(), Dst: ipNet(DefaultRoute(version)), Type: unix.RTN_UNREACHABLE, Table: table,
		Protocol: protocol, Priority: lowestPriority,
	}); err != nil {
		return fmt.Errorf("cannot restrict the IPv%d routes: %w", version, err)
	}
	return nil
}

// lowestPriority is the metric of a route that is used only if there is no other one.
const lowestPriority = math.MaxInt32

// routesThrough returns copies of those routes that use the interface. First come those without a gateway, because they
// make the gateways of the others reachable.
func routesThrough(routes []netlink.Route, index int) []netlink.Route {
	var direct, indirect []netlink.Route
	for _, route := range routes {
		if route.Type != unix.RTN_UNICAST {
			continue
		}
		for _, hop := range route.MultiPath {
			if hop.LinkIndex == index {
				route.LinkIndex, route.Gw, route.Via, route.Flags = hop.LinkIndex, hop.Gw, hop.Via, hop.Flags
			}
		}
		if route.LinkIndex != index {
			continue
		}
		route.MultiPath, route.Flags = nil, route.Flags&int(netlink.FLAG_ONLINK) // The others describe the state.
		if route.Gw == nil && route.Via == nil {
			direct = append(direct, route)
		} else {
			indirect = append(indirect, route)
		}
	}
	return slices.Concat(direct, indirect)
}
