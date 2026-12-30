package services

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

// OpenVPNServer is a machine with several OpenVPN servers, which differ in how they treat their clients. All of them
// accept connections on both addresses of the machine and give the clients an IPv4 and an IPv6 address. The clients use
// the internet with the addresses of the machine.
type OpenVPNServer struct {
	Addresses
	// UDP and TCP have clients with a certificate, which is part of the configuration file.
	UDP OpenVPNTunnel `json:"udp"`
	TCP OpenVPNTunnel `json:"tcp"`
	// UserPass asks for the username and the password instead. It uses UDP.
	UserPass OpenVPNTunnel `json:"user_pass"`
	Credentials
	// RouteOnly is only a way to the network of the web server. Its clients keep their default route and their DNS server.
	// It uses UDP and certificates.
	RouteOnly OpenVPNTunnel `json:"route_only"`
}

// An OpenVPNTunnel is one of the servers.
type OpenVPNTunnel struct {
	// ConfigFile is the configuration of the client, which connects to the IPv4 address. Every user can read it.
	ConfigFile string `json:"config_file"`
	// DNS has the addresses of a DNS server that can only be reached through the VPN. The server tells its clients to use
	// it, except for RouteOnly.
	DNS Addresses `json:"dns"`
	// ClientOptions is the path of a file that does not exist. The server reads it whenever a client connects, so the options
	// for clients can change, see --client-config-dir in openvpn(8).
	ClientOptions string `json:"client_options"`

	name     string // of the network interface
	protocol string // udp or tcp
	port     uint16
	// network and network6 contain the addresses of the clients. The first address is that of the server and of DNS.
	network, network6 netip.Prefix
	userPass          bool
	routeOnly         bool
}

func newOpenVPNServer() *OpenVPNServer {
	s := &OpenVPNServer{
		Addresses:   openVPNAddresses,
		UDP:         newOpenVPNTunnel("udp", "udp", 1194, "10.40.1.0/24", "fd40:1::/64"),
		TCP:         newOpenVPNTunnel("tcp", "tcp", 1194, "10.40.2.0/24", "fd40:2::/64"),
		UserPass:    newOpenVPNTunnel("user-pass", "udp", 1195, "10.40.3.0/24", "fd40:3::/64"),
		Credentials: newCredentials(),
		RouteOnly:   newOpenVPNTunnel("route-only", "udp", 1196, "10.40.4.0/24", "fd40:4::/64"),
	}
	s.UserPass.userPass = true
	s.RouteOnly.routeOnly = true
	return s
}

func newOpenVPNTunnel(name, protocol string, port uint16, network, network6 string) OpenVPNTunnel {
	t := OpenVPNTunnel{
		name: name, protocol: protocol, port: port,
		network: netip.MustParsePrefix(network), network6: netip.MustParsePrefix(network6),
	}
	t.DNS = firstAddresses(t.network, t.network6)
	return t
}

func (s *OpenVPNServer) tunnels() []*OpenVPNTunnel {
	return []*OpenVPNTunnel{&s.UDP, &s.TCP, &s.UserPass, &s.RouteOnly}
}

func (s *OpenVPNServer) start(ctx context.Context, l *Lab) error {
	m, err := l.addServer("openvpn", s.Addresses)
	if err != nil {
		return err
	}
	if err := m.masquerade(ctx); err != nil {
		return err
	}
	serverIdentity, err := newOpenVPNIdentity(l.authority, x509.ExtKeyUsageServerAuth, openVPNName)
	if err != nil {
		return err
	}
	clientIdentity, err := newOpenVPNIdentity(l.authority, x509.ExtKeyUsageClientAuth, "client")
	if err != nil {
		return err
	}
	passwordFile, err := l.writeFile("openvpn/password", s.Username+"\n"+s.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	ca := inline("ca", l.authority.certificatePEM())
	starts := make([]func(context.Context) error, 0, len(s.tunnels()))
	for _, t := range s.tunnels() {
		directory, err := l.addDirectory("openvpn/" + t.name + "-clients")
		if err != nil {
			return err
		}
		t.ClientOptions = filepath.Join(directory, "DEFAULT")
		serverConfig := t.serverConfig(passwordFile) + ca + serverIdentity
		clientConfig := t.clientConfig(s.IPv4) + ca
		if !t.userPass {
			clientConfig += clientIdentity
		}
		starts = append(starts, func(ctx context.Context) error {
			return t.start(ctx, l, m, serverConfig, clientConfig)
		})
	}
	return inParallel(ctx, starts...)
}

// start writes the configuration of the client, starts the server and waits until it is ready.
func (t *OpenVPNTunnel) start(ctx context.Context, l *Lab, m *Machine, serverConfig, clientConfig string) error {
	var err error
	if t.ConfigFile, err = l.writeFile("openvpn/"+t.name+".ovpn", clientConfig, 0o644); err != nil {
		return err
	}
	path, err := l.writeFile("openvpn/"+t.name+".conf", serverConfig, 0o600)
	if err != nil {
		return err
	}
	if err := l.DNS.listen(ctx, m, t.DNS.All()...); err != nil {
		return err
	}
	daemon, err := l.startDaemon(m, "openvpn-"+t.name, "openvpn", "--config", path)
	if err != nil {
		return err
	}
	for _, address := range m.All() {
		err := daemon.waitUntil(ctx, func(ctx context.Context) error { return t.probe(ctx, l.router, address) })
		if err != nil {
			return err
		}
	}
	return nil
}

// newOpenVPNIdentity returns a new certificate and its key as part of a configuration.
func newOpenVPNIdentity(a *authority, usage x509.ExtKeyUsage, name string) (string, error) {
	certificate, key, err := a.issuePEM(usage, name)
	if err != nil {
		return "", err
	}
	return inline("cert", certificate) + inline("key", key), nil
}

// inline returns the content of a file as part of a configuration.
func inline(option, content string) string {
	return "<" + option + ">\n" + content + "</" + option + ">\n"
}

// serverConfig returns the configuration without certificates. The server uses both addresses of its machine.
func (t *OpenVPNTunnel) serverConfig(passwordFile string) string {
	protocol := "udp6"
	if t.protocol == "tcp" {
		protocol = "tcp6-server"
	}
	lines := []string{
		"proto " + protocol,
		fmt.Sprintf("port %d", t.port),
		"dev-type tun",
		"dev " + t.name,
		"topology subnet",
		"server " + withNetmask(t.network),
		fmt.Sprintf("server-ipv6 %s", t.network6),
		"dh none",
		"duplicate-cn", // All clients have the same certificate.
		"client-config-dir " + filepath.Dir(t.ClientOptions),
		"keepalive 10 60",
		"verb 3",
	}
	if t.userPass {
		lines = append(lines,
			"verify-client-cert none",
			"username-as-common-name",
			// The server writes the username and the password to a file, and appends its path to this command.
			"script-security 2",
			fmt.Sprintf(`auth-user-pass-verify "/usr/bin/cmp --silent %s" via-file`, passwordFile),
		)
	}
	if t.routeOnly {
		network, network6 := targetNetwork.prefixes()
		lines = append(lines,
			fmt.Sprintf(`push "route %s"`, withNetmask(network)),
			fmt.Sprintf(`push "route-ipv6 %s"`, network6),
		)
	} else {
		lines = append(lines,
			`push "redirect-gateway def1 ipv6 bypass-dhcp"`,
			fmt.Sprintf(`push "dhcp-option DNS %s"`, t.DNS.IPv4),
			fmt.Sprintf(`push "dhcp-option DNS %s"`, t.DNS.IPv6),
		)
	}
	return strings.Join(lines, "\n") + "\n"
}

// clientConfig returns the configuration without certificates.
func (t *OpenVPNTunnel) clientConfig(server netip.Addr) string {
	lines := []string{
		"client",
		"dev tun",
		"proto " + t.protocol,
		fmt.Sprintf("remote %s %d", server, t.port),
		"nobind",
		"remote-cert-tls server",
		"verb 3",
	}
	if t.userPass {
		lines = append(lines, "auth-user-pass")
	}
	return strings.Join(lines, "\n") + "\n"
}

// withNetmask formats an IPv4 network like "192.0.2.0 255.255.255.0".
func withNetmask(network netip.Prefix) string {
	return fmt.Sprintf("%s %s", network.Addr(), net.IP(net.CIDRMask(network.Bits(), network.Addr().BitLen())))
}

const (
	// The first byte of a message contains its type and the number of the key, which is 0 here.
	openVPNClientReset = 7 << 3
	openVPNServerReset = 8 << 3
	// openVPNProbeTimeout is short because the server does not answer a message that has arrived too early.
	openVPNProbeTimeout = time.Second
)

// probe sends the message that begins a connection, and waits for the answer.
func (t *OpenVPNTunnel) probe(ctx context.Context, m *Machine, server netip.Addr) error {
	conn, err := m.dial(ctx, t.protocol, netip.AddrPortFrom(server, t.port))
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(openVPNProbeTimeout))
	// The type, the ID of the session, the number of confirmed messages and the number of this one
	message := make([]byte, 1+8+1+4)
	message[0] = openVPNClientReset
	rand.Read(message[1:9])
	answer := make([]byte, 1)
	if t.protocol == "tcp" { // The length precedes every message.
		message = append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...)
		answer = make([]byte, 3)
	}
	if _, err := conn.Write(message); err != nil {
		return err
	}
	if _, err := io.ReadAtLeast(conn, answer, len(answer)); err != nil {
		return err
	}
	if got := answer[len(answer)-1]; got != openVPNServerReset {
		return fmt.Errorf("the server has answered with the message type %d", got>>3)
	}
	return nil
}

func (s *OpenVPNServer) prepareClient(*Lab, *Machine) error { return nil }

func (s *OpenVPNServer) check(ctx context.Context, l *Lab, client *Machine) error {
	for _, t := range s.tunnels() {
		if err := s.checkTunnel(ctx, l, client, t, t == &s.RouteOnly); err != nil {
			return fmt.Errorf("%s: %w", t.name, err)
		}
	}
	daemon, err := s.UserPass.connect(l, client, "-rejected", Credentials{s.Username, "wrong"})
	if err != nil {
		return err
	}
	if err := daemon.waitForLog(ctx, "AUTH_FAILED"); err != nil {
		return fmt.Errorf("the server does not reject a wrong password: %w", err)
	}
	return daemon.stop()
}

// connect starts a client. The suffix belongs to the name of its log. The credentials are only used if the server asks
// for them.
func (t *OpenVPNTunnel) connect(l *Lab, client *Machine, suffix string, login Credentials) (*daemon, error) {
	name := client.Name + "-openvpn-" + t.name + suffix
	args := []string{"--config", t.ConfigFile}
	if t.userPass {
		path, err := l.writeFile("openvpn/"+name+".password", login.Username+"\n"+login.Password+"\n", 0o600)
		if err != nil {
			return nil, err
		}
		args = append(args, "--auth-user-pass", path)
	}
	return l.startDaemon(client, name, "openvpn", args...)
}

func (s *OpenVPNServer) checkTunnel(ctx context.Context, l *Lab, client *Machine, t *OpenVPNTunnel,
	routeOnly bool) error {
	daemon, err := t.connect(l, client, "", s.Credentials)
	if err != nil {
		return err
	}
	if err := daemon.waitForLog(ctx, "Initialization Sequence Completed"); err != nil {
		return err
	}
	if err := client.expectVPN(ctx, s.Addresses, t.DNS); err != nil {
		return err
	}
	// The web server has a second address, which does not belong to the network that RouteOnly leads to.
	address := s.IPv4
	if routeOnly {
		address = client.IPv4
	}
	if err := client.expectAddress(ctx, address, "https://"+l.DNS.Public.IPv4.String()); err != nil {
		return err
	}
	log, err := daemon.log()
	if err != nil {
		return err
	}
	if pushed := strings.Contains(log, "dhcp-option DNS "+t.DNS.IPv4.String()); pushed == routeOnly {
		return errors.New("the client has got the wrong DNS servers" + daemon.endOfLog())
	}
	return daemon.stop()
}
