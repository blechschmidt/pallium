package nft

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"

	"github.com/blechschmidt/pallium/internal/netaddr"
)

// Table is a table that belongs to pallium alone. Its chains apply to IPv4 and IPv6.
type Table struct {
	Name   string
	Sets   []Set
	Chains []Chain
}

// Set is a set of networks for [ToSet] or a set of connections for [OfConnection]. All elements belong to the same IP
// version, and there has to be at least one.
type Set struct {
	Name        string
	Networks    []netip.Prefix
	Connections []Connection
}

// Connection identifies a connection of a local program with another computer.
type Connection struct {
	LocalPort uint16
	Remote    netip.AddrPort
}

func (s Set) version() ipVersion {
	if len(s.Connections) > 0 {
		return versionOf(s.Connections[0].Remote.Addr())
	}
	return versionOf(s.Networks[0].Addr())
}

// kind returns the type of the elements.
func (s Set) kind() nftables.SetDatatype {
	address := nftables.TypeIPAddr
	if s.version().number == 6 {
		address = nftables.TypeIP6Addr
	}
	if len(s.Connections) == 0 {
		return address
	}
	return nftables.MustConcatSetType(nftables.TypeInetService, address, nftables.TypeInetService)
}

// Chain is a list of rules, which apply to the packets that pass the hook.
type Chain struct {
	Name string
	Hook Hook
	// Drop discards the packets that no rule accepts.
	Drop  bool
	Rules []Rule
}

// Hook is the point in the processing of a packet at which the kernel evaluates a chain.
type Hook struct {
	text     string // in the syntax of nft
	kind     nftables.ChainType
	number   *nftables.ChainHook
	priority *nftables.ChainPriority
}

var (
	// Forward sees the packets that the kernel forwards from one network interface to another.
	Forward = Hook{"type filter hook forward priority filter",
		nftables.ChainTypeFilter, nftables.ChainHookForward, nftables.ChainPriorityFilter}
	// Output sees the packets of local programs.
	Output = Hook{"type filter hook output priority filter",
		nftables.ChainTypeFilter, nftables.ChainHookOutput, nftables.ChainPriorityFilter}
	// Reroute sees the packets of local programs as well. If a rule sets their mark, the kernel chooses the route again.
	Reroute = Hook{"type route hook output priority mangle",
		nftables.ChainTypeRoute, nftables.ChainHookOutput, nftables.ChainPriorityMangle}
	// Raw sees all packets from other computers as they arrive, before connection tracking and address translation.
	Raw = Hook{"type filter hook prerouting priority raw",
		nftables.ChainTypeFilter, nftables.ChainHookPrerouting, nftables.ChainPriorityRaw}
	// Arrival sees all packets from other computers before the kernel chooses their route. The destination of an answer is
	// already the original one if its connection uses address translation.
	Arrival = Hook{"type filter hook prerouting priority dstnat + 10",
		nftables.ChainTypeFilter, nftables.ChainHookPrerouting, nftables.ChainPriorityRef(*nftables.ChainPriorityNATDest + 10)}
	// DestinationNAT sees the first packet of a connection when it arrives.
	DestinationNAT = Hook{"type nat hook prerouting priority dstnat",
		nftables.ChainTypeNAT, nftables.ChainHookPrerouting, nftables.ChainPriorityNATDest}
	// SourceNAT sees the first packet of a connection when it leaves.
	SourceNAT = Hook{"type nat hook postrouting priority srcnat",
		nftables.ChainTypeNAT, nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource}
)

// String returns the table in the syntax of nft.
func (t Table) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", t.Name)
	for _, set := range t.Sets {
		var elements []string
		for _, connection := range set.Connections {
			elements = append(elements, fmt.Sprintf("%d . %s . %d",
				connection.LocalPort, connection.Remote.Addr(), connection.Remote.Port()))
		}
		for _, network := range netaddr.Minimize(set.Networks) {
			text := network.String()
			if network.IsSingleIP() {
				text = network.Addr().String()
			}
			elements = append(elements, text)
		}
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype %s\n", set.Name, set.kind().Name)
		if len(set.Networks) > 0 {
			b.WriteString("\t\tflags interval\n")
		}
		fmt.Fprintf(&b, "\t\telements = { %s }\n\t}\n", strings.Join(elements, ", "))
	}
	for _, chain := range t.Chains {
		policy := "accept"
		if chain.Drop {
			policy = "drop"
		}
		fmt.Fprintf(&b, "\tchain %s {\n\t\t%s; policy %s;\n", chain.Name, chain.Hook.text, policy)
		for _, rule := range chain.Rules {
			fmt.Fprintf(&b, "\t\t%s\n", rule)
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}")
	return b.String()
}

// Load creates the table. If there is already one with the same name, the new one replaces it.
func (t Table) Load() error {
	err := transaction(func(conn *nftables.Conn) error {
		table := &nftables.Table{Name: t.Name, Family: nftables.TableFamilyINet}
		conn.AddTable(table) // The kernel refuses to delete a table that does not exist.
		conn.DelTable(table)
		conn.AddTable(table)
		for i, set := range t.Sets {
			if err := set.add(conn, table, uint32(i+1)); err != nil {
				return fmt.Errorf("set %s: %w", set.Name, err)
			}
		}
		for _, chain := range t.Chains {
			policy := nftables.ChainPolicyAccept
			if chain.Drop {
				policy = nftables.ChainPolicyDrop
			}
			added := conn.AddChain(&nftables.Chain{
				Table: table, Name: chain.Name, Type: chain.Hook.kind, Hooknum: chain.Hook.number,
				Priority: chain.Hook.priority, Policy: &policy,
			})
			for _, rule := range chain.Rules {
				conn.AddRule(&nftables.Rule{Table: table, Chain: added, Exprs: rule.compile()})
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("cannot load the nftables table %s: %w", t.Name, err)
	}
	return nil
}

// elementsPerMessage limits the number of elements in a message, because the kernel limits the length of an attribute to
// 64 KiB.
const elementsPerMessage = 1000

var errMixedVersions = errors.New("the elements belong to different IP versions")

// add adds the set to a transaction. The ID distinguishes it from the other sets of the transaction. The library would
// choose one with a global variable, which is not safe for concurrent use.
func (s Set) add(conn *nftables.Conn, table *nftables.Table, id uint32) error {
	set := &nftables.Set{Table: table, ID: id, Name: s.Name, KeyType: s.kind(), Interval: len(s.Networks) > 0}
	if err := conn.AddSet(set, nil); err != nil {
		return err
	}
	var elements []nftables.SetElement
	for _, network := range netaddr.Minimize(s.Networks) {
		if versionOf(network.Addr()) != s.version() {
			return errMixedVersions
		}
		elements = append(elements, nftables.SetElement{Key: network.Masked().Addr().AsSlice()})
		// An interval without an end contains all further addresses.
		if end := netaddr.Last(network).Next(); end.IsValid() {
			elements = append(elements, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
		}
	}
	for _, connection := range s.Connections {
		if versionOf(connection.Remote.Addr()) != s.version() {
			return errMixedVersions
		}
		// Each part occupies a multiple of 4 bytes.
		elements = append(elements, nftables.SetElement{Key: slices.Concat(
			binaryutil.BigEndian.PutUint16(connection.LocalPort), []byte{0, 0},
			connection.Remote.Addr().AsSlice(),
			binaryutil.BigEndian.PutUint16(connection.Remote.Port()), []byte{0, 0},
		)})
	}
	for part := range slices.Chunk(elements, elementsPerMessage) {
		if err := conn.SetAddElements(set, part); err != nil {
			return err
		}
	}
	return nil
}

// Delete deletes a table of pallium. It is not an error if the table does not exist.
func Delete(name string) error {
	err := transaction(func(conn *nftables.Conn) error {
		table := &nftables.Table{Name: name, Family: nftables.TableFamilyINet}
		conn.AddTable(table) // The kernel refuses to delete a table that does not exist.
		conn.DelTable(table)
		return nil
	})
	if err != nil {
		return fmt.Errorf("cannot delete the nftables table %s: %w", name, err)
	}
	return nil
}

// Tables returns the names of all tables that apply to IPv4 and IPv6.
func Tables() ([]string, error) {
	conn, err := open()
	if err != nil {
		return nil, err
	}
	defer conn.CloseLasting()
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("cannot list the nftables tables: %w", explain(err))
	}
	names := make([]string, len(tables))
	for i, table := range tables {
		names[i] = table.Name
	}
	return names, nil
}
