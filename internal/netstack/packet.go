package netstack

import (
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// ttl is the number of routers that a packet of the stack can pass.
const ttl = 64

// newPacket returns a datagram or an echo message with the given data. The data of an echo message includes its header,
// but the ports replace the identifier in it. The header of the Internet Protocol is missing.
func newPacket(protocol tcpip.TransportProtocolNumber, from, to netip.AddrPort, data []byte) *stack.PacketBuffer {
	message := data
	if protocol != header.UDPProtocolNumber {
		data = data[header.ICMPv4MinimumSize:] // It is the same size for IPv6.
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv6MinimumSize + header.UDPMinimumSize, Payload: buffer.MakeWithData(data),
	})
	pkt.NICID, pkt.TransportProtocolNumber = nic, protocol
	sum := checksum.Checksum(data, 0)
	switch protocol {
	case header.UDPProtocolNumber:
		udp := header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize))
		length := uint16(header.UDPMinimumSize + len(data))
		udp.Encode(&header.UDPFields{SrcPort: from.Port(), DstPort: to.Port(), Length: length})
		sum = checksum.Combine(sum, header.PseudoHeaderChecksum(protocol, from.Addr(), to.Addr(), length))
		if sum = ^udp.CalculateChecksum(sum); sum == 0 {
			sum = 0xffff // Zero means that there is no checksum.
		}
		udp.SetChecksum(sum)
	case header.ICMPv4ProtocolNumber:
		echo := header.ICMPv4(pkt.TransportHeader().Push(header.ICMPv4MinimumSize))
		copy(echo, message)
		echo.SetIdent(to.Port())
		echo.SetChecksum(header.ICMPv4Checksum(echo, sum))
	case header.ICMPv6ProtocolNumber:
		echo := header.ICMPv6(pkt.TransportHeader().Push(header.ICMPv6EchoMinimumSize))
		copy(echo, message)
		echo.SetIdent(to.Port())
		echo.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: echo, Src: from.Addr(), Dst: to.Addr(), PayloadCsum: sum, PayloadLen: len(data),
		}))
	}
	return pkt
}

// addNetworkHeader adds the header of the Internet Protocol. It is only suitable for packets that the stack quotes.
func addNetworkHeader(pkt *stack.PacketBuffer, from, to netip.Addr) {
	size := pkt.Size()
	pkt.NetworkProtocolNumber = protocolOf(from)
	if from.Is4() {
		ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(header.IPv4MinimumSize + size), TTL: ttl, Protocol: uint8(pkt.TransportProtocolNumber),
			SrcAddr: from, DstAddr: to,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		return
	}
	header.IPv6(pkt.NetworkHeader().Push(header.IPv6MinimumSize)).Encode(&header.IPv6Fields{
		PayloadLength: uint16(size), TransportProtocol: pkt.TransportProtocolNumber, HopLimit: ttl, SrcAddr: from, DstAddr: to,
	})
}

// write sends a packet from newPacket to a program.
func (s *netStack) write(from, to netip.Addr, pkt *stack.PacketBuffer) error {
	route, err := s.stack.FindRoute(nic, from, to, protocolOf(to), false)
	if err != nil {
		return asError(err)
	}
	defer route.Release()
	return asError(route.WritePacket(stack.NetworkHeaderParams{Protocol: pkt.TransportProtocolNumber, TTL: ttl}, pkt))
}

// isEchoRequest says whether a message of ICMP or ICMPv6 is an echo request.
func isEchoRequest(protocol tcpip.TransportProtocolNumber, message []byte) bool {
	return isEcho(protocol, message, header.ICMPv4Echo, header.ICMPv6EchoRequest)
}

// isEchoReply says whether a message of ICMP or ICMPv6 is the answer to an echo request.
func isEchoReply(protocol tcpip.TransportProtocolNumber, message []byte) bool {
	return isEcho(protocol, message, header.ICMPv4EchoReply, header.ICMPv6EchoReply)
}

func isEcho(protocol tcpip.TransportProtocolNumber, message []byte, ipv4 header.ICMPv4Type, ipv6 header.ICMPv6Type) bool {
	if len(message) < header.ICMPv4MinimumSize {
		return false
	}
	if protocol == header.ICMPv4ProtocolNumber {
		return header.ICMPv4(message).Type() == ipv4
	}
	return header.ICMPv6(message).Type() == ipv6
}
