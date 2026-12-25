package netstack

import (
	"errors"
	"fmt"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	// nic is the number of the only network interface of a stack.
	nic = 1
	// maxBufferSize limits the data in each direction of a connection that the receiver has not read yet.
	maxBufferSize = 4 << 20
	// timeWait is the time in which the stack ignores new connections with the addresses of a previous one. Between the
	// programs and the stack, no old packets are on their way that could be mistaken for those of a new connection.
	timeWait = 0
)

// netStack answers the packets of programs in place of their destinations.
type netStack struct {
	config Config
	stack  *stack.Stack
}

// newStack creates a stack that receives the packets of the programs through the given device.
func newStack(link stack.LinkEndpoint, config Config) (*netStack, error) {
	s := &netStack{config: config, stack: stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})}
	if err := s.setOptions(); err != nil {
		return nil, fmt.Errorf("cannot configure the network stack: %w", err)
	}
	connections, flows := newConnections(s), newFlows(s)
	s.stack.SetTransportProtocolHandler(header.TCPProtocolNumber, connections.handle)
	s.stack.SetTransportProtocolHandler(header.UDPProtocolNumber, flows.handleUDP)
	s.stack.SetTransportProtocolHandler(header.ICMPv4ProtocolNumber, flows.handleEcho)
	s.stack.SetTransportProtocolHandler(header.ICMPv6ProtocolNumber, flows.handleEcho)
	if err := s.connect(link); err != nil {
		return nil, fmt.Errorf("cannot connect the network stack: %w", err)
	}
	return s, nil
}

func (s *netStack) setOptions() error {
	// The buffers start small and grow for connections that need it.
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: maxBufferSize}
	send := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: maxBufferSize}
	moderate, sack, wait := tcpip.TCPModerateReceiveBufferOption(true), tcpip.TCPSACKEnabled(true), tcpip.TCPTimeWaitTimeoutOption(timeWait)
	for _, option := range []tcpip.SettableTransportProtocolOption{&receive, &send, &moderate, &sack, &wait} {
		if err := s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, option); err != nil {
			return asError(err)
		}
	}
	return nil
}

// connect attaches the device. From now on, the stack answers packets.
func (s *netStack) connect(link stack.LinkEndpoint) error {
	if err := s.stack.CreateNICWithOptions(nic, link, stack.NICOptions{Disabled: true}); err != nil {
		return asError(err)
	}
	for _, address := range s.config.Addresses {
		own := tcpip.ProtocolAddress{Protocol: protocolOf(address.Addr()), AddressWithPrefix: address}
		if err := s.stack.AddProtocolAddress(nic, own, stack.AddressProperties{}); err != nil {
			return asError(err)
		}
	}
	// The stack receives packets to all addresses, and answers in place of their owners.
	if err := errors.Join(asError(s.stack.SetPromiscuousMode(nic, true)), asError(s.stack.SetSpoofing(nic, true))); err != nil {
		return err
	}
	s.stack.SetRouteTable([]tcpip.Route{
		{Destination: netip.PrefixFrom(netip.IPv4Unspecified(), 0), NIC: nic},
		{Destination: netip.PrefixFrom(netip.IPv6Unspecified(), 0), NIC: nic},
	})
	return asError(s.stack.EnableNIC(nic))
}

// protocolOf returns the number of the protocol to which an address belongs.
func protocolOf(address netip.Addr) tcpip.NetworkProtocolNumber {
	if address.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

// asError converts an error of gVisor, whose type does not implement the interface error.
func asError(err tcpip.Error) error {
	if err == nil {
		return nil
	}
	return errors.New(err.String())
}
