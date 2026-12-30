package netstack

import (
	"errors"
	"log/slog"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// rejection is the reason why a packet does not reach its destination. The program gets a corresponding error.
type rejection int

const (
	// accepted means that there is no such reason.
	accepted rejection = iota
	// lost means that the program does not get an answer, as if the packet was lost on its way.
	lost
	// refused means that the destination exists, but nobody uses the port.
	refused
	networkUnreachable
	hostUnreachable
	// prohibited means that the firewall of the host does not permit the packet.
	prohibited
)

// rejectionOf returns the reason for an error of a socket of the host.
func rejectionOf(err error) rejection {
	if err == nil {
		return accepted
	}
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return lost // It is a timeout.
	}
	switch errno {
	case unix.ECONNREFUSED:
		return refused
	// The host can also lack an address of this IP version.
	case unix.ENETUNREACH, unix.ENETDOWN, unix.EADDRNOTAVAIL, unix.EAFNOSUPPORT:
		return networkUnreachable
	case unix.EHOSTUNREACH, unix.EHOSTDOWN:
		return hostUnreachable
	case unix.EACCES, unix.EPERM:
		return prohibited
	default: // For example, there are too many open files. The program can try it again.
		return lost
	}
}

// message is what a program gets for a rejection.
type message struct {
	ipv4 stack.RejectIPv4WithICMPType
	ipv6 stack.RejectIPv6WithICMPType
}

var (
	messages = map[rejection]message{
		refused:            {stack.RejectIPv4WithICMPPortUnreachable, stack.RejectIPv6WithICMPPortUnreachable},
		networkUnreachable: {stack.RejectIPv4WithICMPNetUnreachable, stack.RejectIPv6WithICMPNoRoute},
		hostUnreachable:    {stack.RejectIPv4WithICMPHostUnreachable, stack.RejectIPv6WithICMPAddrUnreachable},
		prohibited:         {stack.RejectIPv4WithICMPAdminProhibited, stack.RejectIPv6WithICMPAdminProhibited},
	}
	// tcpReset is the message if a server refuses a connection.
	tcpReset = message{stack.RejectIPv4WithTCPReset, stack.RejectIPv6WithTCPReset}
)

// reject tells a program why its packet does not reach the destination.
func (s *netStack) reject(pkt *stack.PacketBuffer, reason rejection) {
	answer, ok := messages[reason]
	if !ok {
		return
	}
	if reason == refused && pkt.TransportProtocolNumber == header.TCPProtocolNumber {
		answer = tcpReset
	}
	var err tcpip.Error
	// With this hook, the answer comes from the destination of the packet, and not from the stack.
	const hook = stack.Input
	switch protocol := s.stack.NetworkProtocolInstance(pkt.NetworkProtocolNumber).(type) {
	case stack.RejectIPv4WithHandler:
		err = protocol.SendRejectionError(pkt, answer.ipv4, hook)
	case stack.RejectIPv6WithHandler:
		err = protocol.SendRejectionError(pkt, answer.ipv6, hook)
	}
	if err != nil {
		slog.Debug("cannot tell a program that its packet has been rejected", "error", err)
	}
}
