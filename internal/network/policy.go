package network

import (
	"fmt"
	"math"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// protocol identifies routes and routing rules of pallium, like those of other programs in
	// /etc/iproute2/rt_protos. The number is arbitrary.
	protocol = 112

	// firstTable is the preferred number for a routing table. It consists of the letters "plm".
	firstTable = 0x706c6d

	// BypassMark marks the packets of a program that must not use a [Bridge]. Any mark has this effect. This one differs
	// from that for packets that have to use it.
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
		routes, err := listRoutes(handle, version, unix.RT_TABLE_MAIN)
		if err != nil {
			return err
		}
		for _, route := range routesThrough(routes, link.Attrs().Index) {
			route.Table, route.Protocol = table, protocol
			if err := handle.RouteAdd(&route); err != nil {
				return fmt.Errorf("cannot copy the route to %s through the interface %s: %w", route.Dst, outgoing, err)
			}
		}
		// Without this, packets could use another interface.
		if err := addUnreachableRoute(handle, version, table); err != nil {
			return err
		}
	}
	return nil
}

// RouteFrom makes the packets that arrive on another interface leave through this end, which is the device of a tunnel for
// the given IP versions. The other interface does not have to exist yet.
//
// Packets of other versions are rejected. With a kill switch, this also applies to all packets as soon as the device
// does not exist any more. Otherwise, they use the same routes as those of the programs in the namespace then.
func (e End) RouteFrom(incoming string, provided []Version, killSwitch bool) error {
	return e.withLink(func(handle *netlink.Handle, device netlink.Link) error {
		table, err := unusedTable(handle)
		if err != nil {
			return err
		}
		for _, version := range Versions() {
			if err := addTunnelRoutes(handle, version, device, table, slices.Contains(provided, version), killSwitch); err != nil {
				return err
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

// addTunnelRoutes fills the table of a tunnel for an IP version.
func addTunnelRoutes(handle *netlink.Handle, version Version, device netlink.Link, table int, provided, killSwitch bool) error {
	if provided {
		if err := handle.RouteAdd(&netlink.Route{
			LinkIndex: device.Attrs().Index, Dst: ipNet(DefaultRoute(version)), Table: table, Protocol: protocol,
		}); err != nil {
			return fmt.Errorf("cannot route IPv%d through the interface %s: %w", version, device.Attrs().Name, err)
		}
	}
	if provided && !killSwitch {
		return nil
	}
	return addUnreachableRoute(handle, version, table)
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
