package netstack

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/nested"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// removalTimeout limits how long a request waits for the end of the previous connection. The kernel of the program
	// repeats it after a second.
	removalTimeout = 500 * time.Millisecond
	// removalInterval is the time between two checks whether the previous connection has ended.
	removalInterval = time.Millisecond
)

// gate is the link between a device and a stack. It holds back the request for a connection as long as the stack still
// deals with the previous one that has the same addresses.
//
// If a program interrupts a connection, its kernel forgets it immediately, so the program can use the same port again.
// The stack, however, processes the packets of a connection in the background. A request that arrives before it has
// removed the connection would become part of it, and gVisor refuses all packets that remain at the end.
type gate struct {
	nested.Endpoint
	connections *connections
	waiting     atomic.Int64 // the number of requests that the gate holds back
}

func newGate(link stack.LinkEndpoint, connections *connections) *gate {
	g := &gate{connections: connections}
	g.Init(link, g)
	return g
}

// DeliverNetworkPacket implements [stack.NetworkDispatcher].
func (g *gate) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	request, ok := connectionRequestOf(pkt)
	if !ok || !g.connections.isOccupied(request) {
		g.Endpoint.DeliverNetworkPacket(protocol, pkt)
		return
	}
	if g.waiting.Add(1) > maxAttempts { // The kernel of the program repeats the request.
		g.waiting.Add(-1)
		return
	}
	pkt.IncRef()
	go func() {
		defer pkt.DecRef()
		defer g.waiting.Add(-1)
		ctx, cancel := context.WithTimeout(context.Background(), removalTimeout)
		defer cancel()
		// If the program has lost the previous connection without telling the stack, this takes the full time. The stack then
		// asks the kernel of the program about the connection, which ends it.
		sysutil.WaitFor(ctx, removalInterval, func() bool { return !g.connections.isOccupied(request) })
		g.Endpoint.DeliverNetworkPacket(protocol, pkt)
	}()
}

// connectionRequest describes the first packet of a connection.
type connectionRequest struct {
	id stack.TransportEndpointID
	// sequence is the number of the packet. It stays the same if the kernel of the program repeats the request.
	sequence uint32
}

// isRequest says whether a packet is the first one of a connection.
func isRequest(segment header.TCP) bool {
	const relevant = header.TCPFlagSyn | header.TCPFlagAck | header.TCPFlagRst | header.TCPFlagFin
	return segment.Flags()&relevant == header.TCPFlagSyn
}

// connectionRequestOf examines a packet that starts with the header of the Internet Protocol. The second result says
// whether it is a request.
func connectionRequestOf(pkt *stack.PacketBuffer) (connectionRequest, bool) {
	size := pkt.Data().Size()
	packet, _ := pkt.Data().PullUp(min(size, header.IPv4MaximumHeaderSize+header.TCPMinimumSize))
	var protocol tcpip.TransportProtocolNumber
	var program, server netip.Addr
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if !ip.IsValid(size) || ip.FragmentOffset() != 0 {
			return connectionRequest{}, false
		}
		protocol, program, server = ip.TransportProtocol(), ip.SourceAddress(), ip.DestinationAddress()
		packet = packet[ip.HeaderLength():]
	case header.IPv6Version:
		ip := header.IPv6(packet)
		if !ip.IsValid(size) {
			return connectionRequest{}, false
		}
		// If there is an extension header, this is its type. The kernel does not add any to the packets of a connection.
		protocol, program, server = tcpip.TransportProtocolNumber(ip.NextHeader()), ip.SourceAddress(), ip.DestinationAddress()
		packet = packet[header.IPv6MinimumSize:]
	}
	segment := header.TCP(packet)
	if protocol != header.TCPProtocolNumber || len(segment) < header.TCPMinimumSize || !isRequest(segment) {
		return connectionRequest{}, false
	}
	return connectionRequest{sequence: segment.SequenceNumber(), id: stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(server, segment.DestinationPort()),
		Remote: netip.AddrPortFrom(program, segment.SourcePort()),
	}}, true
}
