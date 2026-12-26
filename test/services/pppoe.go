package services

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
)

const (
	// pppoeProvider is the name that the programs pon and pallium use by default.
	pppoeProvider = "provider"
	// pppoeInterface is the network interface of the machines at home for the DSL line.
	pppoeInterface = "eth1"
	// pppoeSessions is the maximum number of connections.
	pppoeSessions = "20"
)

// The addresses of the PPPoE connections belong to a range that is reserved for providers. The server has the first
// one.
var (
	pppoeServerAddress = netip.MustParseAddr("100.64.0.1")
	pppoeNetwork       = netip.MustParsePrefix("100.64.0.0/24")
)

// PPPoEServer is the server of the provider for DSL connections, which requires a password. The connections support
// only IPv4.
//
// The machines at home have another network interface for it, without any address. Their files in /etc/ppp contain the
// password and the options of the connection, so "pppd call provider" works there.
type PPPoEServer struct {
	Credentials
	// Provider is the name of the file with the options in /etc/ppp/peers.
	Provider string `json:"provider"`
	// Interface is the network interface for the connection.
	Interface string `json:"interface"`
	// Network contains the addresses that the clients get. Other servers see these addresses.
	Network netip.Prefix `json:"network"`
	// DNS is the DNS server that the clients are told to use.
	DNS netip.Addr `json:"dns"`

	options string // path of the file with the options for all connections
}

func newPPPoEServer() *PPPoEServer {
	return &PPPoEServer{
		Credentials: newCredentials(), Provider: pppoeProvider, Interface: pppoeInterface, Network: pppoeNetwork,
		DNS: homeNetwork.router.IPv4,
	}
}

func (s *PPPoEServer) start(ctx context.Context, l *Lab) error {
	var err error
	s.options, err = l.writeFile("pppoe/options", strings.Join([]string{
		"require-chap",
		"ms-dns " + s.DNS.String(),
		"lcp-echo-interval 5",
		"lcp-echo-failure 3",
		"nodefaultroute",
		"noipv6",
	}, "\n")+"\n", 0o644)
	if err != nil {
		return err
	}
	if err := s.writePassword(l.router); err != nil {
		return err
	}
	daemon, err := l.startDaemon(l.router, "pppoe",
		// The PID files of its connections have the same names as those of the clients, which are other computers in reality.
		"unshare", "--mount", "sh", "-c", `mount -t tmpfs tmpfs /run && exec "$@"`, "sh",
		"pppoe-server",
		"-F", // in the foreground
		"-k", // with the PPPoE implementation of the kernel
		"-I", dslNetwork.bridge, "-C", "lab", "-N", pppoeSessions, "-O", s.options,
		"-L", pppoeServerAddress.String(), "-R", pppoeServerAddress.Next().String())
	if err != nil {
		return err
	}
	if err := s.prepareClient(l, l.Client); err != nil {
		return err
	}
	return daemon.waitUntil(ctx, func(ctx context.Context) error {
		_, err := l.Client.run(ctx, "", "pppoe-discovery", "-I", s.Interface, "-a", "1", "-t", "1") // one attempt
		return err
	})
}

// Connections returns the IDs of the server's processes, one for each connection. Such a process ends some time after its
// connection.
func (s *PPPoEServer) Connections() ([]int, error) {
	out, err := exec.Command("pgrep", "-f", "^pppd plugin .* file "+s.options+" ").Output()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) && exit.ExitCode() == 1 {
		return nil, nil // There is no such process.
	}
	if err != nil {
		return nil, fmt.Errorf("cannot find the connections of the PPPoE server: %w", err)
	}
	var connections []int
	for field := range strings.FieldsSeq(string(out)) {
		id, err := strconv.Atoi(field)
		if err != nil {
			return nil, err
		}
		connections = append(connections, id)
	}
	return connections, nil
}

// writePassword writes a file that the server and the clients have in common.
func (s *PPPoEServer) writePassword(m *Machine) error {
	return m.writeEtc("ppp/chap-secrets", fmt.Sprintf("%q * %q *\n", s.Username, s.Password), 0o600)
}

// dslName returns the name of the router's network interface for the DSL line of a machine.
func dslName(m *Machine) string { return m.Name + "-dsl" }

func (s *PPPoEServer) prepareClient(l *Lab, client *Machine) error {
	if err := connect(client, l.router, s.Interface, dslName(client), dslNetwork); err != nil {
		return err
	}
	if err := s.writePassword(client); err != nil {
		return err
	}
	// The program pppoeconf creates a similar file.
	return client.writeEtc("ppp/peers/"+s.Provider, strings.Join([]string{
		"plugin rp-pppoe.so " + s.Interface,
		fmt.Sprintf("user %q", s.Username),
		"noipdefault",
		"defaultroute",
		"replacedefaultroute",
		"usepeerdns",
		"hide-password",
		"noauth",
	}, "\n")+"\n", 0o644)
}

func (s *PPPoEServer) check(ctx context.Context, l *Lab, client *Machine) error {
	daemon, err := l.startDaemon(client, client.Name+"-pppoe-rejected", "pppd", "call", s.Provider, "nodetach",
		"user", "mallory", "password", "wrong")
	if err != nil {
		return err
	}
	if err := daemon.waitForLog(ctx, "CHAP authentication failed"); err != nil {
		return fmt.Errorf("the server does not reject a wrong password: %w", err)
	}
	if err := daemon.stop(); err != nil {
		return err
	}

	if daemon, err = l.startDaemon(client, client.Name+"-pppoe", "pppd", "call", s.Provider, "nodetach"); err != nil {
		return err
	}
	if err := daemon.waitForLog(ctx, "primary   DNS address "+s.DNS.String()); err != nil {
		return err
	}
	// The connection is only complete after a script has set up the route.
	err = daemon.waitUntil(ctx, func(ctx context.Context) error {
		got, err := client.curl(ctx, "http://"+WebIPv4Name)
		if err != nil {
			return err
		}
		if address, err := netip.ParseAddr(got); err != nil || !s.Network.Contains(address) {
			return fmt.Errorf("the web server sees the address %q, want one of %s", got, s.Network)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := client.expectDownload(ctx, "--ipv4"); err != nil {
		return err
	}
	return daemon.stop()
}
