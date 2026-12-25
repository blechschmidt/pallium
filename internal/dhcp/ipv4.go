package dhcp

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/blechschmidt/pallium/internal/netaddr"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/relay"
)

const (
	serverPort, clientPort = 67, 68
	// maxMessage is the length of the longest message of a client. Longer ones are not valid without an agreement.
	maxMessage = 1500
	// probeTime is the time in which a machine has to say that it already uses an address.
	probeTime = 500 * time.Millisecond
	// probeInterval is the time for which the server relies on the result. Otherwise, a machine that asks for one address
	// after the other would keep it so busy that nobody else gets an answer. The network of a bridge is so small that
	// looking for the users of all addresses takes much less time.
	probeInterval = 30 * time.Second
)

var everybody = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// neighbors gives access to the hardware addresses of the machines at the bridge. It is implemented by
// [network.Interface].
type neighbors interface {
	FindNeighbor(address netip.Addr, timeout time.Duration) (net.HardwareAddr, error)
	SetNeighbor(address netip.Addr, hardware net.HardwareAddr) error
}

// server4 assigns IPv4 addresses.
type server4 struct {
	// network contains the machines. The server is their gateway.
	network   netip.Prefix
	address   netip.Addr
	dns       []netip.Addr
	neighbors neighbors
	leases    *leases
	// probed says when no other machine has used an address.
	probed map[netip.Addr]time.Time
	// exhausted says that the user knows already that there are not enough addresses.
	exhausted bool
}

func newServer4(prefix netip.Prefix, dns []netip.Addr, neighbors neighbors) *server4 {
	return &server4{
		network: prefix, address: network.OuterAddress(prefix), dns: dns, neighbors: neighbors,
		// The host has the address before the first one, and the last one of the network is for broadcasts.
		leases: newLeases(network.InnerAddress(prefix).Next(), netaddr.Last(prefix).Prev()),
		probed: make(map[netip.Addr]time.Time),
	}
}

// serve answers the messages that arrive at a socket until the context is cancelled.
func (s *server4) serve(ctx context.Context, conn *net.UDPConn) {
	buffer := make([]byte, maxMessage)
	for {
		size, err := conn.Read(buffer)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("cannot receive a DHCP message", "error", err)
			relay.Pause(ctx)
			continue
		}
		answer, to, err := s.handle(buffer[:size], time.Now())
		if err != nil {
			slog.Debug("ignored a DHCP message", "error", err)
			continue
		}
		if answer == nil {
			continue
		}
		if err := relay.Send(conn, answer, netip.AddrPortFrom(to, clientPort)); err != nil {
			slog.Debug("cannot send a DHCP message", "to", to, "error", err)
		}
	}
}

// handle returns the answer to a message and the address to which it has to be sent. If there is no answer, it is nil.
func (s *server4) handle(data []byte, now time.Time) (answer []byte, to netip.Addr, err error) {
	m, err := parseClientMessage(data)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if m.server.IsValid() && m.server != s.address {
		if m.kind == request { // The client has accepted the offer of another server.
			s.leases.release(m.client(), now)
		}
		return nil, netip.Addr{}, nil
	}
	switch m.kind {
	case discover:
		address, ok := s.choose(m, now)
		if !ok {
			if !s.exhausted {
				slog.Warn("There are too many machines at the bridge, so not all of them get an IPv4 address.", "network", s.network)
			}
			s.exhausted = true
			return nil, netip.Addr{}, nil
		}
		s.leases.offer(m.client(), address, now)
		return s.assignment(m, offer, address), s.destination(m, address), nil
	case request:
		address := m.requested
		if !address.IsValid() { // The client extends its lease.
			address = m.current
			s.leases.keep(m.client(), address)
		}
		if !s.isAvailable(m, address, now) {
			slog.Debug("a machine at the bridge wants an address that is not available", "machine", m.hardware.String(), "address", address)
			return s.newMessage(m, refuse).bytes(), everybody, nil
		}
		s.leases.assign(m.client(), address, now.Add(leaseTime))
		slog.Debug("a machine at the bridge has got an address", "machine", m.hardware.String(), "address", address)
		return s.assignment(m, acknowledge, address), s.destination(m, address), nil
	case decline:
		s.leases.decline(m.client(), m.requested, now)
	case release:
		s.leases.release(m.client(), now)
	case inform:
		if s.address.Less(m.current) && m.current.Less(netaddr.Last(s.network)) {
			answer := s.newMessage(m, acknowledge)
			answer.setAddress(currentPosition, m.current)
			s.addSettings(answer)
			return answer.bytes(), m.current, nil
		}
	}
	return nil, netip.Addr{}, nil
}

// choose returns an address that a client can get.
func (s *server4) choose(m clientMessage, now time.Time) (netip.Addr, bool) {
	for {
		address, ok := s.leases.choose(m.client(), m.hardware, m.requested, now)
		if !ok || s.isAvailable(m, address, now) {
			return address, ok
		}
	}
}

// isAvailable says whether a client can get an address. The first time, it makes sure that no other machine uses it. For
// example, there may be one that has got it in an earlier session, of which nothing is known any more.
func (s *server4) isAvailable(m clientMessage, address netip.Addr, now time.Time) bool {
	if !s.leases.isAvailable(m.client(), m.hardware, address, now) {
		return false
	}
	if s.leases.has(m.client(), address) || now.Sub(s.probed[address]) < probeInterval {
		return true
	}
	user, err := s.neighbors.FindNeighbor(address, probeTime)
	if err != nil {
		slog.Warn("cannot find out whether an address is in use", "address", address, "error", err)
		return true
	}
	if user == nil || bytes.Equal(user, m.hardware) {
		s.probed[address] = now
		return true
	}
	slog.Debug("a machine at the bridge uses an address without a lease", "machine", user.String(), "address", address)
	s.leases.block(address, user, now)
	return false
}

// destination returns the address to which an answer has to be sent if a client gets an address.
func (s *server4) destination(m clientMessage, address netip.Addr) netip.Addr {
	switch {
	case m.current == address: // The client extends its lease.
		return address
	case m.wantsBroadcast():
		return everybody
	}
	// The client does not answer questions about its address before it knows it.
	if err := s.neighbors.SetNeighbor(address, m.hardware); err != nil {
		slog.Debug("a DHCP message has to be sent to all machines", "error", err)
		return everybody
	}
	return address
}

func (s *server4) newMessage(to clientMessage, kind messageType) *serverMessage {
	return newServerMessage(to, kind, s.address)
}

// assignment returns a message with an address for a client.
func (s *server4) assignment(to clientMessage, kind messageType, address netip.Addr) []byte {
	m := s.newMessage(to, kind)
	m.setAddress(currentPosition, to.current)
	m.setAddress(assignedPosition, address)
	m.addDuration(optionLeaseTime, leaseTime)
	m.addDuration(optionRenewalTime, leaseTime/2)
	m.addDuration(optionRebindingTime, leaseTime*7/8)
	s.addSettings(m)
	return m.bytes()
}

// addSettings adds what a client has to know apart from its address.
func (s *server4) addSettings(m *serverMessage) {
	m.add(optionSubnetMask, net.CIDRMask(s.network.Bits(), s.network.Addr().BitLen())) // It must precede the router.
	m.addAddresses(optionBroadcast, netaddr.Last(s.network))
	m.addAddresses(optionRouter, s.address)
	m.addAddresses(optionDNS, s.dns...)
}
