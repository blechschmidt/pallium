package nft

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// Rule is a sequence of conditions and actions. The kernel evaluates them from left to right, and stops at the first
// condition that is not met.
type Rule []Expr

// String returns the rule in the syntax of nft.
func (r Rule) String() string {
	texts := make([]string, len(r))
	for i, e := range r {
		texts[i] = e.text
	}
	return strings.Join(texts, " ")
}

func (r Rule) compile() []expr.Any {
	var result []expr.Any
	for _, e := range r {
		result = append(result, e.code...)
	}
	return result
}

// Expr is a condition or an action.
type Expr struct {
	text string     // in the syntax of nft
	code []expr.Any // for the kernel
}

// The kernel evaluates expressions with registers. No expression relies on what a previous one has left in them.
const (
	register  = 1
	register2 = 2
)

// match returns a condition: it loads a value into the register and compares it with the given data.
func match(text string, load expr.Any, op expr.CmpOp, data []byte) Expr {
	return Expr{text, []expr.Any{load, &expr.Cmp{Op: op, Register: register, Data: data}}}
}

// and combines expressions to a single one, which has the text of the last one.
func and(exprs ...Expr) Expr {
	return Expr{exprs[len(exprs)-1].text, Rule(exprs).compile()}
}

// In matches packets that have arrived on the network interface with the given name.
func In(name string) Expr { return matchInterface("iifname", expr.MetaKeyIIFNAME, expr.CmpOpEq, name) }

// Out matches packets that leave through the network interface with the given name.
func Out(name string) Expr { return matchInterface("oifname", expr.MetaKeyOIFNAME, expr.CmpOpEq, name) }

// NotOut matches packets that leave through any other network interface.
func NotOut(name string) Expr {
	return matchInterface("oifname", expr.MetaKeyOIFNAME, expr.CmpOpNeq, name)
}

func matchInterface(key string, code expr.MetaKey, op expr.CmpOp, name string) Expr {
	data := make([]byte, unix.IFNAMSIZ)
	copy(data, name)
	return match(fmt.Sprintf("%s %s%q", key, operator(op), name), &expr.Meta{Key: code, Register: register}, op, data)
}

// operator returns the text for the comparison. Nothing stands for equality.
func operator(op expr.CmpOp) string {
	if op == expr.CmpOpNeq {
		return "!= "
	}
	return ""
}

// ipVersion describes where the headers of an IP version contain the addresses.
type ipVersion struct {
	number      int
	name        string
	protocol    byte
	source      uint32 // offset of the source address
	destination uint32
	length      uint32 // of an address
}

func versionOf(address netip.Addr) ipVersion {
	if address.Is4() {
		return ipVersion{4, "ip", unix.NFPROTO_IPV4, 12, 16, 4}
	}
	return ipVersion{6, "ip6", unix.NFPROTO_IPV6, 8, 24, 16}
}

// check matches packets of the IP version. In a table for both, this has to precede every access to a header.
func (v ipVersion) check() Expr {
	return match("", &expr.Meta{Key: expr.MetaKeyNFPROTO, Register: register}, expr.CmpOpEq, []byte{v.protocol})
}

func (v ipVersion) load(offset, register uint32) *expr.Payload {
	return &expr.Payload{
		DestRegister: register, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: v.length,
	}
}

// From matches packets with a source address in the network.
func From(network netip.Prefix) Expr {
	version := versionOf(network.Addr())
	return matchNetwork(version, version.name+" saddr", version.source, network)
}

// To matches packets with a destination address in the network.
func To(network netip.Prefix) Expr {
	version := versionOf(network.Addr())
	return matchNetwork(version, version.name+" daddr", version.destination, network)
}

func matchNetwork(version ipVersion, key string, offset uint32, network netip.Prefix) Expr {
	network = network.Masked()
	text := key + " " + network.String()
	code := []expr.Any{version.load(offset, register)}
	if network.IsSingleIP() {
		text = key + " " + network.Addr().String()
	} else {
		mask := make([]byte, version.length)
		for i := range network.Bits() {
			mask[i/8] |= 0x80 >> (i % 8)
		}
		code = append(code, &expr.Bitwise{
			SourceRegister: register, DestRegister: register, Len: version.length, Mask: mask, Xor: make([]byte, version.length),
		})
	}
	code = append(code, &expr.Cmp{Op: expr.CmpOpEq, Register: register, Data: network.Addr().AsSlice()})
	return and(version.check(), Expr{text, code})
}

// ToHost matches packets whose destination is an address of this computer.
func ToHost() Expr {
	return match("fib daddr type local", &expr.Fib{Register: register, FlagDADDR: true, ResultADDRTYPE: true}, expr.CmpOpEq,
		binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL))
}

// ToSet matches packets with a destination address in a [Set] of the same table, which consists of networks.
func ToSet(set Set) Expr {
	version := set.version()
	return and(version.check(), Expr{version.name + " daddr @" + set.Name, []expr.Any{
		version.load(version.destination, register), &expr.Lookup{SourceRegister: register, SetName: set.Name},
	}})
}

// OfConnection matches packets that a local program sends on one of the connections in a [Set] of the same table.
func OfConnection(protocol Protocol, set Set) Expr {
	version := set.version()
	// The kernel compares consecutive registers of 4 bytes with the elements.
	const localPort = unix.NFT_REG32_00
	const address = localPort + 1
	remotePort := address + version.length/4
	text := fmt.Sprintf("%[1]s sport . %[2]s daddr . %[1]s dport @%[3]s", protocol, version.name, set.Name)
	return and(version.check(), protocol.check(), Expr{text, []expr.Any{
		loadPort(sourcePort, localPort), version.load(version.destination, address), loadPort(destinationPort, remotePort),
		&expr.Lookup{SourceRegister: localPort, SetName: set.Name},
	}})
}

// A Protocol is a transport protocol.
type Protocol byte

const (
	TCP Protocol = unix.IPPROTO_TCP
	UDP Protocol = unix.IPPROTO_UDP
)

func (p Protocol) String() string {
	if p == TCP {
		return "tcp"
	}
	return "udp"
}

// check matches packets of the protocol. This has to precede every access to a port.
func (p Protocol) check() Expr {
	return match("", &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: register}, expr.CmpOpEq, []byte{byte(p)})
}

// NotOf matches packets of all other protocols.
func NotOf(protocol Protocol) Expr {
	return match(fmt.Sprintf("meta l4proto != %s", protocol), &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: register}, expr.CmpOpNeq,
		[]byte{byte(protocol)})
}

// NotOpening matches all TCP packets except for the first one of a connection.
func NotOpening() Expr {
	const offsetOfFlags, syn, ack = 13, 0x02, 0x10
	return and(TCP.check(), Expr{"tcp flags != syn / syn,ack", []expr.Any{
		&expr.Payload{DestRegister: register, Base: expr.PayloadBaseTransportHeader, Offset: offsetOfFlags, Len: 1},
		&expr.Bitwise{SourceRegister: register, DestRegister: register, Len: 1, Mask: []byte{syn | ack}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: register, Data: []byte{syn}},
	}})
}

// NeighborDiscovery matches the messages with which computers and routers in a network find each other over IPv6. No router
// passes them on.
func NeighborDiscovery() Expr {
	const routerSolicitation, redirect = 133, 137 // The other messages have the numbers between them.
	load := &expr.Payload{DestRegister: register, Base: expr.PayloadBaseTransportHeader, Len: 1}
	return Expr{"icmpv6 type 133-137", []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: register}, &expr.Cmp{Op: expr.CmpOpEq, Register: register, Data: []byte{unix.IPPROTO_ICMPV6}},
		load, &expr.Range{Op: expr.CmpOpEq, Register: register, FromData: []byte{routerSolicitation}, ToData: []byte{redirect}},
	}}
}

// The offsets of the ports are the same in the headers of all transport protocols.
const (
	sourcePort      = 0
	destinationPort = 2
)

func loadPort(offset, register uint32) *expr.Payload {
	return &expr.Payload{DestRegister: register, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2}
}

// ToPort matches packets with the given destination port.
func ToPort(protocol Protocol, port uint16) Expr {
	return matchPort(protocol, "dport", destinationPort, port)
}

func matchPort(protocol Protocol, key string, offset uint32, port uint16) Expr {
	return and(protocol.check(), match(fmt.Sprintf("%s %s %d", protocol, key, port), loadPort(offset, register),
		expr.CmpOpEq, binaryutil.BigEndian.PutUint16(port)))
}

// State is a set of states in which the connection tracking of the kernel sees a packet.
type State uint32

const (
	// Established is a packet of a connection in which packets have already been sent in both directions.
	Established State = State(expr.CtStateBitESTABLISHED)
	// Related is a packet that refers to such a connection, for example an error message.
	Related State = State(expr.CtStateBitRELATED)
	// Untracked is a packet that the kernel does not assign to a connection, such as those of the neighbor discovery of
	// IPv6, without which the namespaces cannot find each other.
	Untracked State = State(expr.CtStateBitUNTRACKED)
)

func (s State) String() string {
	var names []string
	for _, state := range []struct {
		state State
		name  string
	}{{Established, "established"}, {Related, "related"}, {Untracked, "untracked"}} {
		if s&state.state != 0 {
			names = append(names, state.name)
		}
	}
	return strings.Join(names, ",")
}

// InState matches packets in one of the states.
func InState(states State) Expr {
	return Expr{"ct state " + states.String(), []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: register},
		&expr.Bitwise{
			SourceRegister: register, DestRegister: register, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(uint32(states)), Xor: make([]byte, 4),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: register, Data: make([]byte, 4)},
	}}
}

// IsReply matches packets of a connection that the other side has started.
func IsReply() Expr {
	return match("ct direction reply", &expr.Ct{Key: expr.CtKeyDIRECTION, Register: register}, expr.CmpOpEq, []byte{1})
}

// Marked matches packets that have a mark.
func Marked() Expr {
	return match("meta mark != 0x00000000", &expr.Meta{Key: expr.MetaKeyMARK, Register: register}, expr.CmpOpNeq,
		make([]byte, 4))
}

// SetMark sets the mark of a packet, which policy routing can use.
func SetMark(mark uint32) Expr {
	return Expr{fmt.Sprintf("meta mark set 0x%08x", mark), []expr.Any{
		&expr.Immediate{Register: register, Data: binaryutil.NativeEndian.PutUint32(mark)},
		&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: register},
	}}
}

// Masquerade replaces the source address with that of the network interface through which the packet leaves. When the
// interface disappears, the kernel forgets the connections. It is allowed only in chains with the hook [SourceNAT].
func Masquerade() Expr { return Expr{"masquerade", []expr.Any{&expr.Masq{}}} }

// DNAT replaces the destination address and port. A condition for the protocol must precede it. It is allowed only in
// chains with the hook [DestinationNAT].
func DNAT(destination netip.AddrPort) Expr {
	version := versionOf(destination.Addr())
	// Without a condition for an address, nft displays the one for the IP version.
	text := fmt.Sprintf("meta nfproto ipv%d dnat %s to %s", version.number, version.name, destination)
	return and(version.check(), Expr{text, []expr.Any{
		&expr.Immediate{Register: register, Data: destination.Addr().AsSlice()},
		&expr.Immediate{Register: register2, Data: binaryutil.BigEndian.PutUint16(destination.Port())},
		&expr.NAT{
			Type: expr.NATTypeDestNAT, Family: uint32(version.protocol), RegAddrMin: register, RegProtoMin: register2,
			Specified: true,
		},
	}})
}

// Accept ends the evaluation of the chain in which the packet has entered the table. Other tables can still drop the
// packet.
func Accept() Expr { return verdict("accept", expr.VerdictAccept, "") }

// Drop discards the packet.
func Drop() Expr { return verdict("drop", expr.VerdictDrop, "") }

// Reject discards the packet and tells the sender that there is no route to its destination.
func Reject() Expr {
	return Expr{"reject with icmpx no-route", []expr.Any{
		&expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_NO_ROUTE},
	}}
}

// Return continues with the chain that has jumped to the current one, or with the policy.
func Return() Expr { return verdict("return", expr.VerdictReturn, "") }

func jump(chain string) Expr { return verdict("jump "+chain, expr.VerdictJump, chain) }

func verdict(text string, kind expr.VerdictKind, chain string) Expr {
	return Expr{text, []expr.Any{&expr.Verdict{Kind: kind, Chain: chain}}}
}

// Counter counts the packets that reach it.
func Counter() Expr { return Expr{"counter packets 0 bytes 0", []expr.Any{&expr.Counter{}}} }
