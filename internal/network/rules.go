package network

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/blechschmidt/pallium/internal/nft"
)

const (
	// tablePrefix precedes the name of an interface in the names of the tables of pallium. There is one for each end of a
	// link that needs rules.
	tablePrefix = "pallium-"
	// chainPrefix is the same for the chains in the tables of iptables. The names must be shorter than 29 bytes, because
	// iptables could not display them otherwise.
	chainPrefix = "pallium."
	// dnsPort is the port of DNS servers.
	dnsPort = 53
)

// Filter says which traffic of the inner namespace the outer one forwards. Connections in the opposite direction are
// never possible.
type Filter struct {
	// KillSwitch is the interface through which the traffic must not leave: the one that leads to the previous namespace.
	// If it is set, the traffic can only leave through the interface that the hop provides, or not at all while the hop
	// does not work. In this case, the programs get an error at once.
	KillSwitch string
	// Restricted contains the IP versions to which this applies.
	Restricted []Version
	// Exceptions precede the other rules. They can accept traffic in spite of KillSwitch, for example DNS queries to a
	// server in the previous namespace.
	Exceptions []nft.Rule
	// DNS contains the addresses of a DNS server in the outer namespace, at most one for each IP version. It answers all
	// queries that programs send over UDP, although they have asked other servers.
	DNS []netip.Addr
}

// answers are the packets of connections that the other side has started.
const answers = nft.Established | nft.Related

// setTable returns the rules for the outer end of a link in a set of namespaces.
func setTable(name string, networks []netip.Prefix, filter Filter) nft.Table {
	rules := append([]nft.Rule{}, filter.Exceptions...)
	rules = append(rules, nft.Rule{nft.Out(name), nft.InState(answers), nft.Accept()})
	for _, network := range networks {
		rule := nft.Rule{nft.In(name)}
		if slices.Contains(filter.Restricted, VersionOf(network.Addr())) {
			rule = append(rule, nft.NotOut(filter.KillSwitch))
		}
		rules = append(rules, append(rule, nft.From(network), nft.Accept()))
	}
	if len(filter.Restricted) > 0 {
		rules = append(rules, nft.Rule{nft.In(name), nft.Out(filter.KillSwitch), nft.Reject()})
	}
	table := nft.Table{Name: tablePrefix + name, Chains: []nft.Chain{
		protection(name),
		{Name: "forward", Hook: nft.Forward, Drop: true, Rules: rules},
		masquerading(networks),
	}}
	if len(filter.DNS) > 0 {
		chain := nft.Chain{Name: "prerouting", Hook: nft.DestinationNAT}
		for _, server := range filter.DNS {
			chain.Rules = append(chain.Rules,
				nft.Rule{nft.In(name), nft.ToPort(nft.UDP, dnsPort), nft.DNAT(netip.AddrPortFrom(server, dnsPort))})
		}
		table.Chains = append(table.Chains, chain)
	}
	return table
}

// hostTable returns the rules for the end of the first link on the host. In contrast to [setTable], they must not affect
// any other traffic.
func hostTable(name string, networks []netip.Prefix) nft.Table {
	forward := []nft.Rule{{nft.Out(name), nft.InState(answers), nft.Accept()}}
	for _, network := range networks {
		forward = append(forward, nft.Rule{nft.In(name), nft.From(network), nft.Accept()})
	}
	forward = append(forward, nft.Rule{nft.In(name), nft.Drop()}, nft.Rule{nft.Out(name), nft.Drop()})
	return nft.Table{Name: tablePrefix + name, Chains: []nft.Chain{
		protection(name),
		{Name: "forward", Hook: nft.Forward, Rules: forward},
		// Programs of the host must not connect to the services of a hop, such as the proxy of Tor. Untracked packets include
		// the neighbor discovery of IPv6.
		{Name: "output", Hook: nft.Output, Rules: []nft.Rule{
			{nft.Out(name), nft.InState(answers | nft.Untracked), nft.Accept()},
			{nft.Out(name), nft.Drop()},
		}},
		masquerading(networks),
	}}
}

// protection returns a chain that keeps the services on the loopback interface out of reach of everybody behind the given
// interface. The kernel always does this for IPv6. For IPv4, a system can switch it off with the parameter
// route_localnet, which new network namespaces inherit.
func protection(name string) nft.Chain {
	return nft.Chain{Name: "arrival", Hook: nft.Raw, Rules: []nft.Rule{{nft.In(name), nft.To(loopbackIPv4), nft.Drop()}}}
}

// masquerading returns a chain that hides the addresses of the inner namespace.
func masquerading(networks []netip.Prefix) nft.Chain {
	chain := nft.Chain{Name: "postrouting", Hook: nft.SourceNAT}
	for _, network := range networks {
		chain.Rules = append(chain.Rules, nft.Rule{nft.From(network), nft.Masquerade()})
	}
	return chain
}

// tableWithoutRoutes returns the rules as long as the programs of the host do not use the bridge.
func (b Bridge) tableWithoutRoutes(networks []netip.Prefix) nft.Table {
	b.Routes = nil
	return b.table(networks, nil, 0)
}

// table returns the rules for the end of the bridge on the host. The connections are those that are older than the rules.
func (b Bridge) table(networks []netip.Prefix, existing []connections, mark uint32) nft.Table {
	device := b.device()
	table := nft.Table{Name: tablePrefix + b.Name}
	if len(b.Routes) > 0 {
		chain := nft.Chain{Name: "output", Hook: nft.Reroute, Rules: []nft.Rule{
			// Whoever sets a mark wants to choose the route itself. For example, WireGuard keeps its own packets out of its
			// tunnel in this way.
			{nft.Marked(), nft.Return()},
			// Without these messages, other computers in the network of the host could not find it.
			{nft.NeighborDiscovery(), nft.Return()},
		}}
		// The kernel knows the direction only of those connections that began after the first use of connection tracking.
		// For the others, it is the direction of the first packet that it has seen.
		for _, connections := range existing {
			b.addConnections(&table, &chain, connections, mark)
		}
		// The answers to a connection from outside have to go back to where the connection has come from. Otherwise, the
		// computer could not be reached over SSH any more. The first packet of a TCP connection is never such an answer. If
		// it seems to be one, another computer has sent a packet with a forged sender, so that the connection of a program of
		// the host would bypass the bridge.
		chain.Rules = append(chain.Rules,
			nft.Rule{nft.NotOf(nft.TCP), nft.IsReply(), nft.Return()}, nft.Rule{nft.NotOpening(), nft.IsReply(), nft.Return()})
		if b.ReservedBypass {
			for _, set := range []nft.Set{{Name: "reserved4", Networks: reservedIPv4}, {Name: "reserved6", Networks: reservedIPv6}} {
				table.Sets = append(table.Sets, set)
				chain.Rules = append(chain.Rules, nft.Rule{nft.ToSet(set), nft.Return()})
			}
		}
		for _, set := range []nft.Set{
			{Name: "routes4", Networks: filterVersion(b.Routes, IPv4)}, {Name: "routes6", Networks: filterVersion(b.Routes, IPv6)},
		} {
			if len(set.Networks) > 0 {
				table.Sets = append(table.Sets, set)
				chain.Rules = append(chain.Rules, nft.Rule{nft.ToSet(set), nft.SetMark(mark)})
			}
		}
		table.Chains = append(table.Chains, chain, nft.Chain{Name: "prerouting", Hook: nft.Arrival, Rules: []nft.Rule{
			// With the mark, the reverse path filter looks for the route to the sender in the table of the bridge. Answers for
			// other computers have to leave through the default table, so they do not get it.
			{nft.In(device), nft.ToHost(), nft.SetMark(mark)},
		}})
	}
	// The sender has chosen its address for the default route. The addresses of the bridge itself can remain. If the kernel
	// filters the traffic of Ethernet bridges, this includes that of other machines, which must not use the address of the
	// host.
	postrouting := nft.Chain{Name: "postrouting", Hook: nft.SourceNAT}
	for _, network := range networks {
		postrouting.Rules = append(postrouting.Rules, nft.Rule{nft.Out(device), nft.From(network), nft.Return()})
	}
	postrouting.Rules = append(postrouting.Rules, nft.Rule{nft.Out(device), nft.Masquerade()})
	table.Chains = append(table.Chains, protection(device),
		// The chain must not use the host as a gateway, because its traffic would bypass all hops. Filtered traffic of an
		// Ethernet bridge has the same interface in both directions.
		nft.Chain{Name: "forward", Hook: nft.Forward, Rules: []nft.Rule{
			{nft.In(device), nft.InState(answers), nft.Accept()},
			{nft.In(device), nft.NotOut(device), nft.Drop()},
		}},
		postrouting,
	)
	return table
}

// addConnections adds the rules for connections that are older than the table. Those that other computers have opened do not use the
// bridge. All others do, unless there is no route for them.
func (b Bridge) addConnections(table *nft.Table, chain *nft.Chain, existing connections, mark uint32) {
	outgoing := slices.DeleteFunc(slices.Clone(existing.outgoing), func(c nft.Connection) bool { return !b.LeadsTo(c.Remote.Addr()) })
	for _, group := range []struct {
		name        string
		connections []nft.Connection
		action      nft.Expr
	}{{"outgoing", outgoing, nft.SetMark(mark)}, {"incoming", existing.incoming, nft.Return()}} {
		for _, version := range []Version{IPv4, IPv6} {
			set := nft.Set{
				Name: fmt.Sprintf("%s_%v%d", group.name, existing.protocol, version), Connections: filterConnections(group.connections, version),
			}
			if len(set.Connections) > 0 {
				table.Sets = append(table.Sets, set)
				chain.Rules = append(chain.Rules, nft.Rule{nft.OfConnection(existing.protocol, set), group.action})
			}
		}
	}
}

// LeadsTo says whether the programs of the host use the bridge for an address.
func (b Bridge) LeadsTo(address netip.Addr) bool {
	used := slices.ContainsFunc(b.Routes, func(route netip.Prefix) bool { return route.Contains(address) })
	return used && !(b.ReservedBypass && IsReserved(netip.PrefixFrom(address, address.BitLen())))
}

// IsReserved says whether a network is private or reserved, so that it is not a part of the internet.
func IsReserved(network netip.Prefix) bool {
	return slices.ContainsFunc(slices.Concat(reservedIPv4, reservedIPv6), func(reserved netip.Prefix) bool {
		return reserved.Bits() <= network.Bits() && reserved.Contains(network.Addr())
	})
}

func filterVersion(networks []netip.Prefix, version Version) []netip.Prefix {
	var result []netip.Prefix
	for _, network := range networks {
		if VersionOf(network.Addr()) == version {
			result = append(result, network)
		}
	}
	return result
}

func filterConnections(connections []nft.Connection, version Version) []nft.Connection {
	var result []nft.Connection
	for _, connection := range connections {
		if VersionOf(connection.Remote.Addr()) == version {
			result = append(result, connection)
		}
	}
	return result
}

var loopbackIPv4 = netip.MustParsePrefix("127.0.0.0/8")

// Networks that are not part of the internet. By default, traffic for them does not use the bridge, because the local
// network would be cut off otherwise.
var (
	reservedIPv4 = parsePrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4")
	reservedIPv6 = parsePrefixes(
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
		"2002::/16", "2620:4f:8000::/48", "fc00::/7", "fe80::/10", "ff00::/8")
)

func parsePrefixes(texts ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(texts))
	for i, text := range texts {
		prefixes[i] = netip.MustParsePrefix(text)
	}
	return prefixes
}
