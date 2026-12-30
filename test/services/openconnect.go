package services

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const openConnectPort = 443

// The networks of the OpenConnect clients. The server has the first address of each.
var (
	openConnectNetwork  = netip.MustParsePrefix("10.60.0.0/24")
	openConnectNetwork6 = netip.MustParsePrefix("fd60::/64")
)

// OpenConnectServer is an OpenConnect server (ocserv) that requires a password. It gives the clients an IPv4 and an
// IPv6 address. They use the internet with the addresses of its machine.
type OpenConnectServer struct {
	Addresses
	Port uint16 `json:"port"`
	// Name is the name of the server. Its certificate is also valid for the addresses.
	Name string `json:"name"`
	Credentials
	// DNS has the addresses of a DNS server that can only be reached through the VPN. The server tells its clients to use
	// it.
	DNS Addresses `json:"dns"`
}

func newOpenConnectServer() *OpenConnectServer {
	return &OpenConnectServer{
		Addresses: openConnectAddresses, Port: openConnectPort, Name: openConnectName, Credentials: newCredentials(),
		DNS: firstAddresses(openConnectNetwork, openConnectNetwork6),
	}
}

const ocservConfig = `auth = "plain[passwd={{directory}}/passwords]"
tcp-port = {{port}}
udp-port = {{port}}
run-as-user = nobody
run-as-group = nogroup
socket-file = {{directory}}/socket
server-cert = {{directory}}/certificate.pem
server-key = {{directory}}/key.pem
isolate-workers = true
max-clients = 32
max-same-clients = 32
server-stats-reset-time = 604800
keepalive = 60
dpd = 90
try-mtu-discovery = false
compression = false
tls-priorities = "NORMAL"
auth-timeout = 240
cookie-timeout = 300
rekey-time = 172800
use-occtl = false
device = vpns
predictable-ips = true
ipv4-network = {{network}}
ipv6-network = {{network6}}
dns = {{dns}}
dns = {{dns6}}
cisco-client-compat = true
dtls-legacy = true
`

func (s *OpenConnectServer) start(ctx context.Context, l *Lab) error {
	m, err := l.addServer("openconnect", s.Addresses)
	if err != nil {
		return err
	}
	if err := m.masquerade(ctx); err != nil {
		return err
	}
	directory, err := l.addDirectory("openconnect")
	if err != nil {
		return err
	}
	certificate, key, err := l.authority.issuePEM(x509.ExtKeyUsageServerAuth, s.Name, s.IPv4.String(), s.IPv6.String())
	if err != nil {
		return err
	}
	if _, err := l.writeFile("openconnect/certificate.pem", certificate, 0o644); err != nil {
		return err
	}
	if _, err := l.writeFile("openconnect/key.pem", key, 0o600); err != nil {
		return err
	}
	password := s.Password + "\n" + s.Password + "\n" // The program asks for it twice.
	if _, err := m.run(ctx, password, "ocpasswd", "--passwd", directory+"/passwords", s.Username); err != nil {
		return err
	}
	config, err := l.writeFile("openconnect/ocserv.conf", strings.NewReplacer(
		"{{directory}}", directory, "{{port}}", strconv.Itoa(int(s.Port)),
		"{{network}}", openConnectNetwork.String(), "{{network6}}", openConnectNetwork6.String(),
		"{{dns}}", s.DNS.IPv4.String(), "{{dns6}}", s.DNS.IPv6.String(),
	).Replace(ocservConfig), 0o644)
	if err != nil {
		return err
	}
	if err := l.DNS.listen(ctx, m, s.DNS.All()...); err != nil {
		return err
	}
	daemon, err := l.startDaemon(m, "openconnect", "ocserv", "--foreground", "--debug", "2", "--config", config)
	if err != nil {
		return err
	}
	return daemon.waitUntil(ctx, func(ctx context.Context) error {
		_, err := l.Client.curl(ctx, "--output", "/dev/null", "https://"+s.Name)
		return err
	})
}

func (s *OpenConnectServer) prepareClient(*Lab, *Machine) error { return nil }

// openConnectScript sets up the network interface of a client. By default, openconnect calls vpnc-script. That would
// change the DNS server through D-Bus, and thus that of the whole system.
const openConnectScript = `#!/bin/sh
set -e
[ "$reason" = connect ] || exit 0
ip link set "$TUNDEV" mtu "$INTERNAL_IP4_MTU" up
ip address add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
ip address add "$INTERNAL_IP6_ADDRESS/128" dev "$TUNDEV"
for network in {{networks}}; do
	ip route add "$network" dev "$TUNDEV"
done
echo "The DNS servers are $INTERNAL_IP4_DNS"
`

func (s *OpenConnectServer) check(ctx context.Context, l *Lab, client *Machine) error {
	login := []string{"--passwd-on-stdin", "--user", s.Username}
	_, err := client.run(ctx, "wrong\n", "openconnect", append(login, "--authenticate", s.Name)...)
	if err := expectRejection(err, "Login failed"); err != nil {
		return err
	}
	network, network6 := targetNetwork.prefixes()
	networks := fmt.Sprint(network, " ", network6, " ", openConnectNetwork, " ", openConnectNetwork6)
	script, err := l.writeFile("openconnect/"+client.Name+".sh",
		strings.ReplaceAll(openConnectScript, "{{networks}}", networks), 0o755)
	if err != nil {
		return err
	}
	password, err := l.writeFile("openconnect/"+client.Name+".password", s.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	args := append([]string{"-c", `exec openconnect "$@" < "$0"`, password}, login...)
	daemon, err := l.startDaemon(client, client.Name+"-openconnect", "sh", append(args, "--script", script, s.Name)...)
	if err != nil {
		return err
	}
	if err := daemon.waitForLog(ctx, "The DNS servers are "+s.DNS.IPv4.String()); err != nil {
		return err
	}
	if err := client.expectVPN(ctx, s.Addresses, s.DNS); err != nil {
		return err
	}
	return daemon.stop()
}
