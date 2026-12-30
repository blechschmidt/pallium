package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// The following numbers are part of SOCKS 5.
const (
	version5 = 5

	methodNone     = 0
	methodPassword = 2

	passwordVersion = 1

	commandConnect   = 1
	commandAssociate = 3

	addressIPv4 = 1
	addressName = 3
	addressIPv6 = 4
)

// The following numbers are part of SOCKS 4.
const (
	version4 = 4

	granted = 90
	// The proxy asks the computer of the client for the name of the user (RFC 1413).
	noIdentity    = 92
	otherIdentity = 93
)

// The following results are possible in SOCKS 5, in addition to those that only concern a certain server.
const (
	succeeded    = 0
	notPermitted = 2
	notSupported = 7
)

// maxCredentials is the largest length of a username or a password in SOCKS 5.
const maxCredentials = 255

// authenticate negotiates the authentication for SOCKS 5.
func (s Server) authenticate(conn io.ReadWriter) error {
	method := byte(methodNone)
	if s.Username != "" {
		method = methodPassword
	}
	var answer [2]byte
	if err := s.exchange(conn, []byte{version5, 1, method}, answer[:]); err != nil {
		return err
	}
	switch {
	case answer[0] != version5:
		return lastingFailure(unix.ENETUNREACH, "the server at %s is not a SOCKS 5 proxy", s.Address)
	case answer[1] != method && method == methodNone:
		return lastingFailure(unix.EACCES, "the proxy %s requires a username and a password", s)
	case answer[1] != method:
		return lastingFailure(unix.EACCES, "the proxy %s does not accept a username and a password", s)
	case method == methodNone:
		return nil
	case len(s.Username) > maxCredentials || len(s.Password) > maxCredentials:
		return lastingFailure(unix.EACCES, "the username or the password for the proxy %s is too long", s)
	}
	request := append([]byte{passwordVersion, byte(len(s.Username))}, s.Username...)
	request = append(append(request, byte(len(s.Password))), s.Password...)
	if err := s.exchange(conn, request, answer[:]); err != nil {
		return err
	}
	if answer[1] != 0 {
		return lastingFailure(unix.EACCES, "the proxy %s does not accept this username with this password", s)
	}
	return nil
}

// exchange sends a message before the proxy knows the destination, and waits for an answer with a fixed length.
func (s Server) exchange(conn io.ReadWriter, message, answer []byte) error {
	_, err := conn.Write(message)
	if err == nil {
		_, err = io.ReadFull(conn, answer)
	}
	if err != nil {
		return s.explainNegotiation(err)
	}
	return nil
}

// request sends a command of SOCKS 5 and returns the result and the address in the answer. The address is not valid if it is
// a name, or if the proxy has not carried out the command.
func (s Server) request(conn io.ReadWriter, command byte, address netip.AddrPort) (code byte, bound netip.AddrPort, err error) {
	_, err = conn.Write(appendAddress([]byte{version5, command, 0}, address))
	var answer [4]byte
	if err == nil {
		_, err = io.ReadFull(conn, answer[:])
	}
	if err != nil {
		return 0, bound, err
	}
	if answer[0] != version5 {
		return 0, bound, lastingFailure(unix.ENETUNREACH, "the server at %s is not a SOCKS 5 proxy", s.Address)
	}
	if code = answer[1]; code == succeeded {
		bound, err = readAddress(conn, answer[3])
	}
	return code, bound, err
}

// explainReply returns the error for the answer to the request for a connection, or nil if the proxy is connected with the
// destination.
func (s Server) explainReply(code byte) error {
	switch code {
	case succeeded:
		return nil
	case notPermitted:
		return failure(unix.EACCES, "the proxy %s does not permit the connection", s)
	case 3:
		return failure(unix.ENETUNREACH, "the proxy %s cannot reach the network of the server", s)
	case 4:
		return failure(unix.EHOSTUNREACH, "the proxy %s cannot reach the server", s)
	case 5:
		return failure(unix.ECONNREFUSED, "the server has refused the connection of the proxy %s", s)
	case 6:
		return failure(unix.EHOSTUNREACH, "the server has not answered the proxy %s in time", s)
	case notSupported:
		return lastingFailure(unix.ENETUNREACH, "the proxy %s does not support connections to servers", s)
	case 8:
		return failure(unix.ENETUNREACH, "the proxy %s does not support this kind of address", s)
	default:
		return failure(unix.EHOSTUNREACH, "the proxy %s has failed to connect to the server (code %d)", s, code)
	}
}

// explainAssociation returns the error for the answer to the request to pass on datagrams, or nil if the proxy does so. The
// reason is never a certain server, because the proxy does not know any at this time. Some proxies, such as ssh, close the
// connection if they do not know the command.
func (s Server) explainAssociation(code byte, err error) error {
	switch {
	case isTimeout(err):
		return s.noUDP("does not answer the request to pass on datagrams (UDP)")
	case isInterruption(err):
		return s.noUDP("has closed the connection instead of passing on datagrams (UDP)")
	case err != nil || code == succeeded:
		return err
	case code == notPermitted:
		return s.noUDP("does not permit UDP")
	case code == notSupported:
		return s.noUDP("does not support UDP")
	default:
		return s.noUDP("refuses to pass on datagrams (UDP, code %d)", code)
	}
}

// noUDP returns the error for a proxy that does not pass on datagrams.
func (s Server) noUDP(format string, args ...any) error {
	return &Error{message: fmt.Sprintf("the proxy %s "+format, append([]any{s}, args...)...), errno: unix.EACCES, Lasting: true, NoUDP: true}
}

// Associate asks a SOCKS 5 proxy to pass on datagrams, as long as the resulting connection exists. The address is that to
// which the messages from [AppendDatagram] have to be sent. The proxy may only be reachable at its own address, but with
// the same port.
func (s Server) Associate(ctx context.Context, dialer *net.Dialer) (*net.TCPConn, netip.AddrPort, error) {
	if s.Protocol != SOCKS5 || s.NoUDP {
		return nil, netip.AddrPort{}, s.noUDP("does not support UDP")
	}
	var bound netip.AddrPort
	conn, err := s.open(ctx, dialer, func(conn *net.TCPConn) (err error) {
		if err := s.authenticate(conn); err != nil {
			return err
		}
		// The proxy would only accept datagrams from this address if it was not zero. Because of NAT, it is unknown.
		var code byte
		code, bound, err = s.request(conn, commandAssociate, netip.AddrPortFrom(s.unspecified(), 0))
		if err := s.explainAssociation(code, err); err != nil {
			return err
		}
		if bound.Port() == 0 {
			return lastingFailure(unix.EACCES, "the proxy %s does not say where it receives datagrams", s)
		}
		return nil
	})
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	return conn, s.relayAddress(bound), nil
}

func (s Server) unspecified() netip.Addr {
	if s.Address.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// relayAddress returns the address for datagrams. A proxy can announce one that only exists in its own network, for
// example if it is behind NAT.
func (s Server) relayAddress(bound netip.AddrPort) netip.AddrPort {
	own, address := s.Address.Addr(), bound.Addr()
	if !address.IsValid() || address.IsUnspecified() || address.Is4() != own.Is4() || rangeOf(address) < rangeOf(own) {
		address = own
	}
	return netip.AddrPortFrom(address, bound.Port())
}

// rangeOf returns a number that is the larger, the farther away the computers are that can use an address.
func rangeOf(address netip.Addr) int {
	switch {
	case address.IsLoopback():
		return 0
	case address.IsLinkLocalUnicast():
		return 1
	case address.IsPrivate():
		return 2
	default:
		return 3
	}
}

// AppendDatagram adds the header for a destination and the data to a message for a SOCKS 5 proxy.
func AppendDatagram(message []byte, destination netip.AddrPort, data []byte) []byte {
	const noFragment = 0
	return append(appendAddress(append(message, 0, 0, noFragment), destination), data...)
}

// ParseDatagram returns the sender and the data of a message from a SOCKS 5 proxy. The sender is not valid if the message
// is incomplete, or if it is only a fragment.
func ParseDatagram(message []byte) (sender netip.AddrPort, data []byte) {
	if len(message) < 4 || message[2] != 0 {
		return netip.AddrPort{}, nil
	}
	rest := message[4:]
	var size int
	switch message[3] {
	case addressIPv4:
		size = net.IPv4len
	case addressIPv6:
		size = net.IPv6len
	default: // Programs do not know the names of servers.
		return netip.AddrPort{}, nil
	}
	if len(rest) < size+2 {
		return netip.AddrPort{}, nil
	}
	return parseAddress(rest[:size+2]), rest[size+2:]
}

// appendAddress adds an address and a port in the format of SOCKS 5.
func appendAddress(message []byte, address netip.AddrPort) []byte {
	kind := byte(addressIPv6)
	if address.Addr().Is4() {
		kind = addressIPv4
	}
	message = append(append(message, kind), address.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(message, address.Port())
}

// readAddress reads an address of the given kind and a port. If it is a name, the address in the result is not valid.
func readAddress(conn io.Reader, kind byte) (netip.AddrPort, error) {
	var size int
	switch kind {
	case addressIPv4:
		size = net.IPv4len
	case addressIPv6:
		size = net.IPv6len
	case addressName:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return netip.AddrPort{}, err
		}
		size = int(length[0])
	default:
		return netip.AddrPort{}, fmt.Errorf("the proxy has sent an address of the unknown type %d", kind)
	}
	message := make([]byte, size+2)
	if _, err := io.ReadFull(conn, message); err != nil {
		return netip.AddrPort{}, err
	}
	if kind == addressName {
		return netip.AddrPortFrom(netip.Addr{}, binary.BigEndian.Uint16(message[size:])), nil
	}
	return parseAddress(message), nil
}

// parseAddress parses an IP address, followed by a port.
func parseAddress(message []byte) netip.AddrPort {
	address, _ := netip.AddrFromSlice(message[:len(message)-2])
	return netip.AddrPortFrom(address.Unmap(), binary.BigEndian.Uint16(message[len(message)-2:]))
}

// connectSOCKS4 requests a connection through a SOCKS 4 proxy.
func (s Server) connectSOCKS4(conn io.ReadWriter, destination netip.AddrPort) error {
	if !destination.Addr().Is4() {
		return failure(unix.ENETUNREACH, "the proxy %s does not support IPv6", s)
	}
	request := binary.BigEndian.AppendUint16([]byte{version4, commandConnect}, destination.Port())
	request = append(append(request, destination.Addr().AsSlice()...), s.Username...)
	_, err := conn.Write(append(request, 0))
	var answer [8]byte
	if err == nil {
		_, err = io.ReadFull(conn, answer[:])
	}
	switch {
	case err != nil:
		return s.explainRequest(err)
	case answer[0] != 0:
		return lastingFailure(unix.ENETUNREACH, "the server at %s is not a SOCKS 4 proxy", s.Address)
	case answer[1] == granted:
		return nil
	case answer[1] == noIdentity || answer[1] == otherIdentity:
		return lastingFailure(unix.EACCES, "the proxy %s does not accept the username", s)
	default:
		return failure(unix.EHOSTUNREACH, "the proxy %s has failed to connect to the server, or does not permit it", s)
	}
}
