package hops

import (
	"net/netip"
	"strings"

	"github.com/blechschmidt/pallium/internal/jsonconf"
	"github.com/blechschmidt/pallium/internal/netaddr"
)

const (
	dnsPort   = 53
	tcpPrefix = "tcp://"
)

// DNSServer is a DNS server for the next namespace.
type DNSServer struct {
	// Address is the IP address and the port of the server. Port 0 stands for port 53. Other ports require TCP.
	Address netip.AddrPort
	// TCP says that pallium forwards the queries of the applications to the server over TCP. This makes DNS work with
	// hops that do not support UDP.
	TCP bool
}

// String returns the server in the format that profiles use.
func (s DNSServer) String() string {
	switch {
	case !s.TCP:
		return s.Address.Addr().String()
	case s.Address.Port() == dnsPort:
		return tcpPrefix + s.Address.Addr().String()
	default:
		return tcpPrefix + s.Address.String()
	}
}

// readDNSServer reads a server in the format <ip> or tcp://<ip>[:<port>].
func readDNSServer(v jsonconf.Value) (DNSServer, error) {
	text, err := v.Text()
	if err != nil {
		return DNSServer{}, err
	}
	address, tcp := strings.CutPrefix(text, tcpPrefix)
	endpoint, err := netaddr.ParseEndpoint(address)
	if err != nil {
		return DNSServer{}, v.At.Errorf("a DNS server must have the format <ip> or tcp://<ip>[:<port>]: %w", err)
	}
	return DNSServer{Address: endpoint, TCP: tcp}, nil
}

// complete returns a copy with a port, or an error if the server is invalid.
func (s DNSServer) complete(at jsonconf.Location) (DNSServer, error) {
	if !s.Address.Addr().IsValid() {
		return s, at.Errorf("the DNS server has no address")
	}
	s.Address = withDefaultPort(s.Address, dnsPort)
	if !s.TCP && s.Address.Port() != dnsPort {
		return s, at.Errorf("a DNS server without %s cannot have a port", tcpPrefix)
	}
	return s, nil
}

// withDefaultPort fills in the port of a server if it is missing.
func withDefaultPort(server netip.AddrPort, port uint16) netip.AddrPort {
	if server.Port() != 0 {
		port = server.Port()
	}
	// Linux connects to an IPv4-mapped IPv6 address over IPv4, so pallium must also set up the routes for IPv4.
	return netip.AddrPortFrom(server.Addr().Unmap(), port)
}
