package services

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// A Packet describes a packet that has been recorded.
type Packet struct {
	Time time.Time
	// Interface is the network interface of the client.
	Interface string
	// Sent says that the client has sent the packet. Otherwise, it has received it.
	Sent bool
	// EtherType is the protocol in the Ethernet frame, for example unix.ETH_P_IP.
	EtherType uint16
	// PPP says that the packet belongs to a PPPoE connection. EtherType is then the protocol within the connection.
	PPP bool
	// Source and Destination are invalid if the packet does not belong to the internet protocol. The ports are 0 if the
	// transport protocol has none.
	Source, Destination netip.AddrPort
	// Protocol is the transport protocol, for example unix.IPPROTO_TCP.
	Protocol uint8
	// Type is the type of an ICMP message.
	Type uint8
	// Refused is the packet that has been answered with this one, if it is an ICMP message that nobody listens at the port, or
	// a TCP reset.
	Refused Datagram
	// Length is the length of the whole frame.
	Length int
}

// A Datagram is identified by its addresses. It can also belong to a TCP connection.
type Datagram struct{ Source, Destination netip.AddrPort }

var protocolNames = map[uint8]string{
	unix.IPPROTO_TCP: "tcp", unix.IPPROTO_UDP: "udp", unix.IPPROTO_ICMP: "icmp", unix.IPPROTO_ICMPV6: "icmp6",
}

// String returns a line like "12:30:00.000000 eth0 udp 203.0.113.10:40000 > 1.1.1.1:53 (70 bytes)".
func (p Packet) String() string {
	content := fmt.Sprintf("ethertype 0x%04x", p.EtherType)
	if p.Destination.IsValid() {
		name, known := protocolNames[p.Protocol]
		if !known {
			name = fmt.Sprintf("protocol %d", p.Protocol)
		}
		content = fmt.Sprintf("%s %s > %s", name, p.Source, p.Destination)
	}
	if p.PPP {
		content = "ppp " + content
	}
	return fmt.Sprintf("%s %s %s (%d bytes)", p.Time.Format("15:04:05.000000"), p.Interface, content, p.Length)
}

// The numbers with which PPP identifies the internet protocol.
const (
	pppIPv4 = 0x0021
	pppIPv6 = 0x0057
)

// The lengths of the headers.
const (
	ethernetHeader = 14
	pppoeHeader    = 8 // including the protocol number of PPP
	ipv4Header     = 20
	ipv6Header     = 40
)

// decodeFrame reads the headers of an Ethernet frame. If the frame is too short, the remaining fields are empty.
func decodeFrame(frame []byte) Packet {
	p := Packet{Length: len(frame)}
	if len(frame) < ethernetHeader {
		return p
	}
	p.EtherType = binary.BigEndian.Uint16(frame[12:])
	content := frame[ethernetHeader:]
	if p.EtherType == unix.ETH_P_PPP_SES && len(content) >= pppoeHeader {
		p.PPP = true
		switch binary.BigEndian.Uint16(content[6:]) {
		case pppIPv4:
			p.EtherType = unix.ETH_P_IP
		case pppIPv6:
			p.EtherType = unix.ETH_P_IPV6
		}
		content = content[pppoeHeader:]
	}
	switch {
	case p.EtherType == unix.ETH_P_IP && len(content) >= ipv4Header:
		p.decodeIPv4(content)
	case p.EtherType == unix.ETH_P_IPV6 && len(content) >= ipv6Header:
		p.decodeIPv6(content)
	}
	return p
}

func (p *Packet) decodeIPv4(packet []byte) {
	p.Protocol = packet[9]
	content := packet[min(len(packet), int(packet[0]&0xf)*4):]
	if offset := binary.BigEndian.Uint16(packet[6:]) & 0x1fff; offset != 0 {
		content = nil // Only the first fragment contains the header of the transport protocol.
	}
	p.decodeTransport(netip.AddrFrom4([4]byte(packet[12:])), netip.AddrFrom4([4]byte(packet[16:])), content)
}

// extensionHeaders are the headers that can be between those of IPv6 and of the transport protocol.
var extensionHeaders = []uint8{unix.IPPROTO_HOPOPTS, unix.IPPROTO_ROUTING, unix.IPPROTO_FRAGMENT, unix.IPPROTO_DSTOPTS}

func (p *Packet) decodeIPv6(packet []byte) {
	p.Protocol = packet[6]
	content := packet[ipv6Header:]
	for len(content) >= 8 && slices.Contains(extensionHeaders, p.Protocol) {
		length := (int(content[1]) + 1) * 8
		if p.Protocol == unix.IPPROTO_FRAGMENT {
			length = 8
			if offset := binary.BigEndian.Uint16(content[2:]) >> 3; offset != 0 {
				length = len(content)
			}
		}
		p.Protocol = content[0]
		content = content[min(len(content), length):]
	}
	p.decodeTransport(netip.AddrFrom16([16]byte(packet[8:])), netip.AddrFrom16([16]byte(packet[24:])), content)
}

func (p *Packet) decodeTransport(source, destination netip.Addr, content []byte) {
	var sourcePort, destinationPort uint16
	switch p.Protocol {
	case unix.IPPROTO_TCP, unix.IPPROTO_UDP:
		if len(content) >= 4 {
			sourcePort, destinationPort = binary.BigEndian.Uint16(content), binary.BigEndian.Uint16(content[2:])
		}
	case unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6:
		if len(content) >= 1 {
			p.Type = content[0]
		}
		p.decodeRefusal(content)
	}
	p.Source, p.Destination = netip.AddrPortFrom(source, sourcePort), netip.AddrPortFrom(destination, destinationPort)
	const tcpFlags, tcpReset = 13, 4
	if p.Protocol == unix.IPPROTO_TCP && len(content) > tcpFlags && content[tcpFlags]&tcpReset != 0 {
		p.Refused = Datagram{p.Destination, p.Source}
	}
}

// decodeRefusal reads an ICMP message that nobody listens at a port. It contains the beginning of the datagram.
func (p *Packet) decodeRefusal(message []byte) {
	const header = 8
	var datagram Packet
	switch {
	case p.Protocol == unix.IPPROTO_ICMP && len(message) >= header+ipv4Header && message[0] == 3 && message[1] == 3:
		datagram.decodeIPv4(message[header:])
	case p.Protocol == unix.IPPROTO_ICMPV6 && len(message) >= header+ipv6Header && message[0] == 1 && message[1] == 4:
		datagram.decodeIPv6(message[header:])
	}
	if datagram.Protocol == unix.IPPROTO_UDP {
		p.Refused = Datagram{datagram.Source, datagram.Destination}
	}
}

// localMessages are the types of ICMPv6 messages that never leave the local network: multicast listener queries and
// reports, and the messages with which computers find routers and neighbors.
var localMessages = []uint8{130, 131, 132, 133, 134, 135, 136, 137, 143}

// isLocal says whether the packet only serves to find other computers in the same network or to manage the line. All
// computers send such packets.
func (p Packet) isLocal() bool {
	if p.Destination.IsValid() {
		return p.Protocol == unix.IPPROTO_ICMPV6 && slices.Contains(localMessages, p.Type)
	}
	return p.PPP || p.EtherType == unix.ETH_P_ARP || p.EtherType == unix.ETH_P_PPP_DISC
}
