package services

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const socksPort = 1080

// SOCKSServer is a SOCKS5 proxy (Dante) that requires a password. It forwards TCP and UDP.
type SOCKSServer struct {
	Addresses
	Port uint16 `json:"port"`
	Credentials
}

func newSOCKSServer() *SOCKSServer {
	return &SOCKSServer{Addresses: socksAddresses, Port: socksPort, Credentials: newCredentials()}
}

// danteConfig is the configuration of the proxy. Dante depends on the order of the lines.
const danteConfig = `logoutput: stderr
internal.protocol: ipv4 ipv6
internal: eth0 port = {{port}}
external.protocol: ipv4 ipv6
external: eth0
clientmethod: none
socksmethod: username
user.privileged: root
user.unprivileged: nobody
client pass {
	from: 0/0 to: 0/0
	log: error connect disconnect
}
socks pass {
	from: 0/0 to: 0/0
	command: bind connect udpassociate bindreply udpreply
	log: error connect disconnect
}
`

func (s *SOCKSServer) start(ctx context.Context, l *Lab) error {
	m, err := l.addServer("socks", s.Addresses)
	if err != nil {
		return err
	}
	if err := m.addUser(ctx, s.Credentials); err != nil { // Dante knows the users of the machine.
		return err
	}
	config, err := l.writeFile("socks/danted.conf",
		strings.ReplaceAll(danteConfig, "{{port}}", strconv.Itoa(int(s.Port))), 0o644)
	if err != nil {
		return err
	}
	daemon, err := l.startDaemon(m, "socks", "danted", "-f", config)
	if err != nil {
		return err
	}
	return daemon.waitUntil(ctx, func(ctx context.Context) error {
		conn, err := s.login(ctx, l.router)
		if err != nil {
			return err
		}
		return conn.Close()
	})
}

func (s *SOCKSServer) prepareClient(*Lab, *Machine) error { return nil }

func (s *SOCKSServer) check(ctx context.Context, l *Lab, client *Machine) error {
	for _, address := range s.All() {
		// The h in the scheme lets the proxy look up the names.
		err := client.expectAddresses(ctx, s.Addresses, "--proxy", proxyURL("socks5h", address, s.Port, s.Credentials))
		if err != nil {
			return err
		}
	}
	if err := client.expectDownload(ctx, "--proxy", proxyURL("socks5h", s.IPv4, s.Port, s.Credentials)); err != nil {
		return err
	}
	for login, message := range map[Credentials]string{
		{s.Username, "wrong"}: "User was rejected by the SOCKS5 server",
		{}:                    "No authentication method was acceptable",
	} {
		_, err := client.curl(ctx, "--proxy", proxyURL("socks5h", s.IPv4, s.Port, login), "http://"+WebName)
		if err := expectRejection(err, message); err != nil {
			return err
		}
	}
	return s.checkUDP(ctx, l, client)
}

// These numbers are part of the messages of the protocol, see RFC 1928 and RFC 1929. This package contains a client of
// its own because curl does not support UDP.
const (
	socksVersion       = 5
	socksUsePassword   = 2 // authentication method
	socksLoginVersion  = 1
	socksUDPAssociate  = 3 // command
	socksIPv4          = 1 // address type
	socksSuccess       = 0
	socksAnswerLength4 = 10 // of a message with an IPv4 address
)

// login connects to the proxy and authenticates.
func (s *SOCKSServer) login(ctx context.Context, m *Machine) (_ net.Conn, err error) {
	conn, err := m.dial(ctx, "tcp", netip.AddrPortFrom(s.IPv4, s.Port))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	login := append([]byte{socksLoginVersion, byte(len(s.Username))}, s.Username...)
	login = append(append(login, byte(len(s.Password))), s.Password...)
	for _, step := range []struct {
		message []byte
		want    [2]byte
	}{
		{[]byte{socksVersion, 1 /* number of methods */, socksUsePassword}, [2]byte{socksVersion, socksUsePassword}},
		{login, [2]byte{socksLoginVersion, socksSuccess}},
	} {
		if _, err := conn.Write(step.message); err != nil {
			return nil, err
		}
		var answer [2]byte
		if _, err := io.ReadFull(conn, answer[:]); err != nil {
			return nil, err
		}
		if answer != step.want {
			return nil, fmt.Errorf("the proxy has answered %v instead of %v", answer, step.want)
		}
	}
	return conn, nil
}

// checkUDP sends a DNS query over UDP through the proxy.
func (s *SOCKSServer) checkUDP(ctx context.Context, l *Lab, client *Machine) error {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	control, err := s.login(ctx, client)
	if err != nil {
		return err
	}
	defer control.Close() // This also ends the forwarding.
	request := []byte{socksVersion, socksUDPAssociate, 0, socksIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := control.Write(request); err != nil {
		return err
	}
	answer := make([]byte, socksAnswerLength4)
	if _, err := io.ReadFull(control, answer); err != nil {
		return err
	}
	if answer[1] != socksSuccess || answer[3] != socksIPv4 {
		return fmt.Errorf("the proxy does not forward UDP: %v", answer)
	}
	relay := netip.AddrPortFrom(netip.AddrFrom4([4]byte(answer[4:])), binary.BigEndian.Uint16(answer[8:]))
	conn, err := client.dial(ctx, "udp", relay)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}

	server := l.DNS.Public.IPv4
	header := append([]byte{0, 0, 0, socksIPv4}, server.AsSlice()...)
	header = binary.BigEndian.AppendUint16(header, dnsPort)
	query, err := newDNSQuery(ResolverName, dnsmessage.TypeA)
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(header, query...)); err != nil {
		return err
	}
	buffer := make([]byte, maximumUDPSize)
	n, err := conn.Read(buffer)
	if err != nil {
		return fmt.Errorf("no answer over UDP: %w", err)
	}
	var message dnsmessage.Message
	if err := message.Unpack(buffer[min(n, len(header)):n]); err != nil {
		return fmt.Errorf("the answer over UDP is invalid: %w", err)
	}
	if len(message.Answers) != 1 {
		return fmt.Errorf("unexpected answer over UDP: %s", message.GoString())
	}
	record, ok := message.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || netip.AddrFrom4(record.A) != server {
		return fmt.Errorf("unexpected answer over UDP: %s", message.GoString())
	}
	for _, query := range l.DNS.Queries() {
		if query.Server == server && query.Protocol == "udp" && query.Client.Addr() == s.IPv4 {
			return nil
		}
	}
	return errors.New("the DNS query did not come from the proxy")
}
