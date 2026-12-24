package services

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNewContainsOnlyTheRequestedServices(t *testing.T) {
	t.Parallel()
	for _, service := range All {
		l, err := New(service)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Collect(maps.Keys(l.services)); !slices.Equal(got, []Service{service}) {
			t.Errorf("the lab with the service %s contains %v", service, got)
		}
		// Tests rely on the public fields, which say whether a service exists.
		description := describe(t, l)
		name := strings.ReplaceAll(string(service), "-", "_")
		for _, other := range All {
			key := strings.ReplaceAll(string(other), "-", "_")
			if _, exists := description[key]; exists != (key == name) {
				t.Errorf("the description of the lab with the service %s contains %s: %v", service, other, exists)
			}
		}
	}
	if _, err := New("socks", "gopher"); err == nil || !strings.Contains(err.Error(), "gopher") {
		t.Errorf("an unknown service leads to the error %v", err)
	}
}

// describe returns the JSON representation, which other programs use.
func describe(t *testing.T, l *Lab) map[string]map[string]any {
	t.Helper()
	l.Client = &Machine{Name: "client", Addresses: clientAddresses}
	content, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	if err := json.Unmarshal(content, &all); err != nil {
		t.Fatal(err)
	}
	objects := make(map[string]map[string]any)
	for key, value := range all {
		if object, ok := value.(map[string]any); ok {
			objects[key] = object
		}
	}
	return objects
}

func TestDescription(t *testing.T) {
	t.Parallel()
	l, err := New(All...)
	if err != nil {
		t.Fatal(err)
	}
	got := describe(t, l)
	for _, test := range []struct {
		object, key string
		want        any
	}{
		{"client", "ipv4", "203.0.113.10"},
		{"client", "name", "client"},
		{"web", "ipv6", "2001:db8:192::80"},
		{"socks", "ipv4", "198.51.100.10"},
		{"socks", "port", 1080.0},
		{"socks", "username", l.SOCKS.Username},
		{"socks", "password", l.SOCKS.Password},
		{"http_proxy", "password", l.HTTPProxy.Password},
		{"ssh", "password", l.SSH.Password},
		{"openvpn", "password", l.OpenVPN.Password},
		{"openconnect", "password", l.OpenConnect.Password},
		{"pppoe", "password", l.PPPoE.Password},
		{"pppoe", "network", "100.64.0.0/24"},
		{"tor", "config_file", "/etc/tor/torrc-defaults"},
	} {
		if got := got[test.object][test.key]; got != test.want {
			t.Errorf("%s.%s: got %v, want %v", test.object, test.key, got, test.want)
		}
	}
}

func TestPasswordsAreUnique(t *testing.T) {
	t.Parallel()
	passwords := make(map[string]bool)
	for range 2 {
		l, err := New(All...)
		if err != nil {
			t.Fatal(err)
		}
		for _, password := range []string{
			l.SOCKS.Password, l.HTTPProxy.Password, l.SSH.Password, l.OpenVPN.Password, l.OpenConnect.Password,
			l.PPPoE.Password,
		} {
			if len(password) < 20 || passwords[password] {
				t.Errorf("the password %q is too short or not unique", password)
			}
			passwords[password] = true
		}
	}
}

func TestInParallel(t *testing.T) {
	t.Parallel()
	// Each function waits for the other one.
	a, b := make(chan struct{}), make(chan struct{})
	err := inParallel(t.Context(),
		func(context.Context) error {
			close(a)
			<-b
			return nil
		},
		func(context.Context) error {
			<-a
			close(b)
			return nil
		})
	if err != nil {
		t.Error(err)
	}

	cause := errors.New("cause")
	ended := false
	err = inParallel(t.Context(),
		func(context.Context) error { return cause },
		func(ctx context.Context) error {
			<-ctx.Done()
			ended = true
			return errors.New("consequence")
		})
	if err != cause || !ended {
		t.Errorf("got the error %v, the other function has ended: %v", err, ended)
	}
}

func TestSaveLogsWithoutSecrets(t *testing.T) {
	t.Parallel()
	l, err := New(SSH, WireGuard)
	if err != nil {
		t.Fatal(err)
	}
	l.directory = t.TempDir()
	for name, content := range map[string]string{
		"logs/ssh.log": "a connection", "http-proxy/http-proxy-access.log": "a request",
		"ssh/client_key": "secret", "wireguard/client.conf": "secret", "openvpn/client.password": "secret",
	} {
		if _, err := l.writeFile(name, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l.DNS.queries = []Query{{Name: WebName, Type: "A", Protocol: "udp", Server: publicResolver.IPv4}}
	l.Web.requests = []Request{{Method: "GET", URL: "http://web.test/"}}

	directory := filepath.Join(t.TempDir(), "new", "directory")
	if err := l.SaveLogs(directory); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"dns.log": "asks 1.1.1.1 over udp for web.test A\n", "web.log": "GET http://web.test/\n",
		"ssh.log": "a connection", "http-proxy-access.log": "a request",
	}
	for _, entry := range entries {
		content, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if part, expected := want[entry.Name()]; !expected || !strings.HasSuffix(string(content), part) {
			t.Errorf("unexpected file %s: %q", entry.Name(), content)
		}
		delete(want, entry.Name())
	}
	if len(want) > 0 {
		t.Errorf("missing files: %v", slices.Collect(maps.Keys(want)))
	}
}

func TestStartRequiresRoot(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("this test cannot run as root")
	}
	l, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Start(t.Context()); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("got the error %v", err)
	}
	if err := l.Close(); err != nil {
		t.Error(err)
	}
	if err := l.Check(t.Context(), SOCKS); err == nil || !strings.Contains(err.Error(), "does not contain") {
		t.Errorf("the check of a missing service leads to the error %v", err)
	}
}

// All servers must have different addresses, because the address that the web server sees is the proof for the way of a
// connection.
func TestAddressesAreUnique(t *testing.T) {
	t.Parallel()
	machines := append([]Addresses{
		homeNetwork.router, serverNetwork.router, targetNetwork.router, clientAddresses, webAddresses, publicResolver,
		socksAddresses, httpProxyAddresses, sshAddresses, openVPNAddresses, wireGuardAddresses, openConnectAddresses,
		torOnionAddresses,
	}, torAddresses...)
	seen := make(map[netip.Addr]bool)
	for _, addresses := range machines {
		if !addresses.IPv4.Is4() || !addresses.IPv6.Is6() {
			t.Errorf("the addresses %v have the wrong order", addresses)
		}
		for _, address := range addresses.All() {
			if seen[address] {
				t.Errorf("two machines have the address %s", address)
			}
			seen[address] = true
		}
	}
	for _, addresses := range machines {
		if addresses == publicResolver {
			continue
		}
		var networks []string
		for _, network := range []ethernet{homeNetwork, serverNetwork, targetNetwork} {
			ipv4, ipv6 := network.prefixes()
			if ipv4.Contains(addresses.IPv4) && ipv6.Contains(addresses.IPv6) {
				networks = append(networks, network.bridge)
			}
		}
		if len(networks) != 1 {
			t.Errorf("the addresses %v belong to the networks %v", addresses, networks)
		}
	}
}

// If two peers had the same address, the server would send the packets of both to the one that came last.
func TestWireGuardPeersHaveDifferentAddresses(t *testing.T) {
	t.Parallel()
	s := newWireGuardServer()
	seen := map[netip.Addr]bool{s.DNS.IPv4: true, s.DNS.IPv6: true}
	for range 3 {
		addresses := s.nextAddresses()
		if !wireGuardNetwork.Contains(addresses.IPv4) || !wireGuardNetwork6.Contains(addresses.IPv6) {
			t.Errorf("the addresses %v do not belong to the VPN", addresses)
		}
		for _, address := range addresses.All() {
			if seen[address] {
				t.Errorf("the address %s is not unique", address)
			}
			seen[address] = true
		}
	}
}

func TestAddressesContain(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]bool{
		"192.0.2.80": true, "2001:db8:192::80": true, "2001:DB8:192:0::80": true,
		"192.0.2.8": false, "": false, "192.0.2.80 ": false, "error": false,
	} {
		if got := webAddresses.Contains(text); got != want {
			t.Errorf("%q: got %v", text, got)
		}
	}
}
