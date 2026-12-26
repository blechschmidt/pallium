package network

import (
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

// table returns the rules for the end of the bridge on the host. The device is the interface that has the addresses:
// either the end of the link itself or the Ethernet bridge that contains it. The connections are those that other
// computers have already opened.
func (b Bridge) table(device string, networks []netip.Prefix, incoming []nft.Connection, mark uint32) nft.Table {
	table := nft.Table{Name: tablePrefix + b.Name}
	if len(b.Routes) > 0 {
		chain := nft.Chain{Name: "output", Hook: nft.Reroute, Rules: []nft.Rule{
			// Whoever sets a mark wants to choose the route itself. For example, WireGuard keeps its own packets out of its
			// tunnel in this way.
			{nft.Marked(), nft.Return()},
			// The answers to a connection from outside have to go back to where the connection has come from. Otherwise, the
			// computer could not be reached over SSH any more.
			{nft.IsReply(), nft.Return()},
		}}
		// The kernel knows the direction only of those connections that began after the first use of connection tracking.
		// For the others, it is the direction of the first packet that it has seen.
		for _, set := range []nft.Set{
			{Name: "incoming4", Connections: filterConnections(incoming, IPv4)},
			{Name: "incoming6", Connections: filterConnections(incoming, IPv6)},
		} {
			if len(set.Connections) > 0 {
				table.Sets = append(table.Sets, set)
				chain.Rules = append(chain.Rules, nft.Rule{nft.OfConnection(set), nft.Return()})
			}
		}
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
