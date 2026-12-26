package integration

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/test/services"
)

// wireGuardHop returns a hop with a configuration file that only the user can read.
func (c palliumClient) wireGuardHop(t *testing.T, content string) object {
	t.Helper()
	return object{"type": "wireguard", "config": c.writeOwn(t, "wg0.conf", content)}
}

// withSetting returns a configuration of WireGuard with another value of a setting. Without a value, the setting is missing.
func withSetting(t *testing.T, content, name, value string) string {
	t.Helper()
	var result strings.Builder
	found := false
	for line := range strings.Lines(content) {
		if strings.HasPrefix(line, name+" = ") {
			found = true
			if line = name + " = " + value + "\n"; value == "" {
				line = ""
			}
		}
		result.WriteString(line)
	}
	if !found {
		t.Fatalf("the configuration does not contain the setting %s", name)
	}
	return result.String()
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// readMTUs is a script that prints the MTU of the tunnel and that of the link to the next hop.
const readMTUs = `for name in wg0 next; do ip -o link show "$name" | sed -E 's/.* mtu ([0-9]+) .*/\1/'; done`

func TestWireGuard(t *testing.T) {
	newPalliumClient(t, services.WireGuard, services.SOCKS, services.HTTPProxy).forEachUser(t, testWireGuard)
}

func testWireGuard(t *testing.T, c palliumClient) {
	server, client := c.lab.WireGuard, c.lab.Client.Addresses
	complete, minimal := readFile(t, server.ConfigFile), readFile(t, server.MinimalConfigFile)
	addresses := strings.Split(strings.TrimPrefix(strings.Split(complete, "\n")[2], "Address = "), ", ")
	endpoint6 := netip.AddrPortFrom(server.IPv6, server.Port).String()
	hop := c.wireGuardHop(t, complete)
	const size = 5 << 20 // The tunnel does not buffer more than a few packets.

	t.Run("egress", func(t *testing.T) {
		c.testEgress(t, chainOf(hop), server.Addresses, server.IPv4, size)
		c.testExit(t, chainOf(c.wireGuardHop(t, withSetting(t, complete, "Endpoint", endpoint6))), server.Addresses, server.IPv6)
	})
	t.Run("dns", func(t *testing.T) {
		c.testPrivateNames(t, chainOf(hop), server.DNS, server.Addresses, server.IPv4)
		c.testNames(t, chainOf(hop.with("dns", []string{public4})), "udp", server.Addresses, server.IPv4)
	})
	t.Run("optional_keys", func(t *testing.T) {
		// The file contains neither PresharedKey nor DNS nor PersistentKeepalive.
		hop := c.wireGuardHop(t, minimal)
		c.testNames(t, chainOf(hop.with("dns", []string{public4, public6})), "udp", server.Addresses, server.IPv4)
		c := c
		c.logLevel = "WARNING"
		s := c.start(t, chainOf(hop).String())
		s.exec(t, 1, `test ! -s /etc/resolv.conf; if timeout 20 getent hosts "$1"; then exit 1; fi`, services.WebName)
		s.end()
		if text := s.text(); !strings.Contains(text, "Programs are unable to look up names") {
			t.Errorf("got the messages %q without a warning", text)
		}
	})
	t.Run("endpoint_name", func(t *testing.T) {
		named := c.wireGuardHop(t, withSetting(t, complete, "Endpoint", "wireguard.test:51820"))
		s := c.start(t, chainOf(named).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()

		// The provider of the client must not get to know the name of the second server. Of several DNS servers, only the first one
		// is asked, unless it does not answer. The search domains of the client are not their business either.
		c.expectRestored(t)
		c.shell(t, "cp -p /etc/resolv.conf /etc/resolv.conf.saved; echo search corp.test >> /etc/resolv.conf")
		defer c.shell(t, "mv /etc/resolv.conf.saved /etc/resolv.conf")
		before := len(c.lab.DNS.Queries())
		capture := c.lab.Capture(t)
		socks := socksHop(c.lab, c.lab.SOCKS.IPv4).with("dns", []string{public4, public6})
		s = c.start(t, chainOf(socks, named).String())
		s.last(t).expectSeenAs(t, public6, server.IPv6)
		s.end()
		missing := c.wireGuardHop(t, withSetting(t, complete, "Endpoint", "missing.test:51820"))
		c.pallium(t, "run", newProfile(t, chainOf(socks, missing).String())).expect(t, 1, "",
			"Error: cannot set up hop 1 (wireguard): cannot look up the name missing.test: no such host\n")
		capture.CheckLeaks(t, c.lab.SOCKS.IPv4)
		asked := make(map[string]bool)
		for _, query := range c.lab.DNS.Queries()[before:] {
			asked[query.Name] = true
			if query.Server.String() != public4 || !c.lab.SOCKS.Contains(query.Client.Addr().String()) {
				t.Errorf("unexpected query: %v", query)
			}
		}
		if want := map[string]bool{"wireguard.test": true, "missing.test": true}; !maps.Equal(asked, want) {
			t.Errorf("got queries for the names %v, want %v", asked, want)
		}
	})

	t.Run("second_hop", func(t *testing.T) {
		socks := socksHop(c.lab, c.lab.SOCKS.IPv4)
		c.testEgress(t, chainOf(socks, hop), server.Addresses, c.lab.SOCKS.IPv4, 1<<20) // The proxy loses many datagrams.
		c.testExit(t, chainOf(hop, socksHop(c.lab, c.lab.SOCKS.IPv6)), c.lab.SOCKS.Addresses, server.IPv4)
	})
	t.Run("same_server_twice", func(t *testing.T) {
		// The second connection to the server goes through the first one, although both have the same address.
		c.testExit(t, chainOf(hop, c.wireGuardHop(t, minimal)), server.Addresses, server.IPv4, func(s clientSession) {
			if got := s.exec(t, 1, "wg show wg0 transfer | cut -f 2,3"); strings.HasPrefix(got, "0") || strings.HasSuffix(got, "\t0") {
				t.Errorf("the second connection has not been used: %q", got)
			}
			for index, want := range []string{"1420", "1340"} {
				if got := s.exec(t, index, readMTUs); got != want+"\n"+want {
					t.Errorf("got the MTUs %q in namespace %d, want %s", got, index, want)
				}
			}
		})
	})

	// With AllowedIPs, only some networks are behind the tunnel.
	const some = "192.0.2.0/24, 2001:db8:192::/64"
	t.Run("split", func(t *testing.T) {
		capture := c.lab.Capture(t)
		s := c.start(t, chainOf(c.wireGuardHop(t, withSetting(t, complete, "AllowedIPs", some+", 10.50.0.1/32, fd50::1/128"))).String())
		s.last(t).expectSeenAs(t, reserved4, server.IPv4)
		s.last(t).expectSeenAs(t, reserved6, server.IPv6)
		for _, address := range []string{public4, public6} {
			s.last(t).expectRejected(t, address)
		}
		if got := s.exec(t, 1, `getent ahostsv4 "$1" | cut -d ' ' -f 1 | sort -u`, services.ResolverName); got != server.DNS.IPv4.String() {
			t.Errorf("the server %q has answered", got)
		}
		s.end()
		capture.CheckLeaks(t, server.IPv4)
	})
	t.Run("split_without_kill_switch", func(t *testing.T) {
		network := chainOf(c.wireGuardHop(t, withSetting(t, minimal, "AllowedIPs", some))).with("kill_switch", false)
		s := c.start(t, network.String())
		for address, want := range map[string]netip.Addr{reserved4: server.IPv4, reserved6: server.IPv6, public4: client.IPv4, public6: client.IPv6} {
			s.last(t).expectSeenAs(t, address, want)
		}
		s.exec(t, 1, `getent hosts "$1"`, services.WebName) // The DNS servers of the host still work.
	})
	t.Run("private_networks", func(t *testing.T) {
		// All private networks are behind the tunnel, as it is usual in a company. The session has a DNS server of its own in front
		// of the tunnel, whose address must be in none of them.
		all := "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fd00::/8, " + some
		dummy := object{"type": "dummy", "dns": []string{"tcp://" + public4}}
		network := chainOf(dummy, c.wireGuardHop(t, withSetting(t, minimal, "AllowedIPs", all))).with("kill_switch", false)
		s := c.start(t, network.String())
		s.last(t).expectSeenAs(t, reserved4, server.IPv4)
		s.last(t).expectSeenAs(t, reserved6, server.IPv6)
		s.last(t).expectSeenAs(t, public6, client.IPv6)
		before := len(c.lab.DNS.Queries())
		s.exec(t, 2, `getent hosts "$1"`, services.WebName)
		queries := c.lab.DNS.Queries()[before:]
		for _, query := range queries {
			if query.Protocol != "tcp" || query.Server.String() != public4 || !client.Contains(query.Client.Addr().String()) {
				t.Errorf("unexpected query: %v", query)
			}
		}
		if len(queries) == 0 {
			t.Error("the DNS server has not got any query")
		}
	})
	t.Run("only_ipv4", func(t *testing.T) {
		// The configuration contains routes for IPv6, but no address. The IPv6 address of the user must remain secret.
		hop := c.wireGuardHop(t, withSetting(t, complete, "Address", addresses[0]))
		for _, killSwitch := range []bool{true, false} {
			capture := c.lab.Capture(t)
			s := c.start(t, chainOf(hop).with("kill_switch", killSwitch).String())
			s.last(t).expectSeenAs(t, public4, server.IPv4)
			s.last(t).expectRejected(t, public6)
			s.end()
			capture.CheckLeaks(t, server.IPv4)
		}
	})
	t.Run("private_ipv6", func(t *testing.T) {
		// The tunnel only leads to the internet with IPv4. Without a kill switch, IPv6 must not reveal the address of the user.
		hop := c.wireGuardHop(t, withSetting(t, minimal, "AllowedIPs", "0.0.0.0/0, 2001:db8:192::/64"))
		capture := c.lab.Capture(t)
		s := c.start(t, chainOf(hop).with("kill_switch", false).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.last(t).expectSeenAs(t, reserved6, server.IPv6)
		s.last(t).expectRejected(t, public6)
		s.end()
		capture.CheckLeaks(t, server.IPv4)
	})
	t.Run("kill_switch", func(t *testing.T) {
		for _, killSwitch := range []bool{true, false} {
			s := c.start(t, chainOf(hop).with("kill_switch", killSwitch).String())
			s.last(t).expectSeenAs(t, public4, server.IPv4)
			s.host(t, 0).expectSeenAs(t, public4, client.IPv4) // The hop itself uses the way to the server.
			s.exec(t, 0, "ip link delete wg0")
			if killSwitch {
				s.last(t).expectRejected(t, public4)
				s.last(t).expectRejected(t, public6)
			} else {
				s.last(t).expectSeenAs(t, public4, client.IPv4)
				s.last(t).expectSeenAs(t, public6, client.IPv6)
			}
			s.end()
		}
	})

	t.Run("settings", func(t *testing.T) {
		// The program wg configures another interface with the same file. Afterwards, both have the same settings.
		var many []string
		for i := range 2500 {
			many = append(many, fmt.Sprintf("20.%d.%d.0/24", i/256, i%256))
		}
		content := withSetting(t, complete, "Address", strings.Join(addresses, ", ")+"\nListenPort = 51821\nFwMark = 0xca6c\nMTU = 1300") +
			"PersistentKeepalive = 25\n[Peer]\nPublicKey = " + strings.Repeat("A", 42) + "E=\nEndpoint = [2001:db8::7]:1234\nAllowedIPs = " + strings.Join(many, ", ") +
			"\n[Peer]\nPublicKey = " + strings.Repeat("A", 42) + "I=\nAllowedIPs = 21.0.0.7/8\nAllowedIPs = 2001:db8:7::/48\n"
		c.testExit(t, chainOf(c.wireGuardHop(t, content)), server.Addresses, server.IPv4, func(s clientSession) {
			got := s.exec(t, 0, "wg showconf wg0")
			want := s.exec(t, 0, `
				ip link add other type wireguard; grep -vE '^(Address|DNS|MTU) = ' "$1" | wg setconf other /dev/stdin
				wg showconf other; ip link delete other`, s.client.writeOwn(t, "settings", content))
			if got != want || strings.Count(got, "\n") < 15 {
				t.Errorf("got the settings\n%.2000s\nwant\n%.2000s", got, want)
			}
			if got := s.exec(t, 0, readMTUs); got != "1300\n1300" {
				t.Errorf("got the MTUs %q", got)
			}
		})
	})
	t.Run("small_mtu", func(t *testing.T) {
		hop := c.wireGuardHop(t, withSetting(t, complete, "Address", addresses[0]+"\nMTU = 1200"))
		s := c.start(t, chainOf(hop).String())
		c.testDownload(t, s, size)
		if got := s.exec(t, 0, readMTUs); got != "1200\n1280" {
			t.Errorf("got the MTUs %q", got)
		}
	})
	t.Run("ignored_settings", func(t *testing.T) {
		c := c
		c.logLevel = "WARNING"
		marker := c.ownDir(t) + "/marker"
		content := withSetting(t, complete, "DNS", server.DNS.IPv4.String()+", example.org\nPostUp = touch "+marker+"\nPostDown = touch "+marker)
		for _, quiet := range []bool{false, true} {
			s := c.start(t, chainOf(c.wireGuardHop(t, content).with("quiet", quiet)).String())
			s.end()
			if text := s.text(); strings.Contains(text, `settings="the search domain example.org, PostUp, PostDown"`) == quiet {
				t.Errorf("got the messages %q with quiet = %v", text, quiet)
			}
		}
		if _, err := os.Stat(marker); err == nil {
			t.Error("a command of the file has been executed")
		}
	})

	t.Run("errors", func(t *testing.T) {
		broken := c.writeOwn(t, "wg0.conf", "[Interface]\nPrivateKey = secret\n")
		http := httpHop(c.lab, c.lab.HTTPProxy.IPv4).with("dns", []string{public4})
		const prefix = "cannot set up hop 0 (wireguard): "
		for _, test := range []struct {
			network object
			want    string
		}{
			{chainOf(object{"type": "wireguard", "config": "/missing"}), prefix + "cannot read the WireGuard configuration: open /missing: no such file or directory"},
			{chainOf(object{"type": "wireguard", "config": broken}), prefix + "invalid WireGuard configuration in " + broken +
				": line 2: PrivateKey: the key does not consist of 32 bytes in base64"},
			{chainOf(c.wireGuardHop(t, withSetting(t, complete, "Endpoint", "missing.test:51820"))), prefix + "cannot look up the name missing.test: no such host"},
			{chainOf(http, hop), "cannot set up hop 1 (wireguard): WireGuard requires UDP, which the previous hops do not support"},
			{chainOf(c.wireGuardHop(t, withSetting(t, complete, "Address", strings.Join(addresses, ", ")+"\nMTU = 1279"))),
				prefix + "the MTU in the configuration of WireGuard is 1279, but IPv6 requires at least 1280"},
			{chainOf(c.wireGuardHop(t, withSetting(t, withSetting(t, complete, "Address", addresses[0]), "AllowedIPs", "::/0"))),
				prefix + "the settings AllowedIPs and Address in the configuration of WireGuard have no IP version in common"},
		} {
			c.expectRestored(t)
			c.pallium(t, "run", newProfile(t, test.network.String())).expect(t, 1, "", "Error: "+test.want+"\n")
			c.expectNoSession(t)
		}
	})
	t.Run("cleanup", func(t *testing.T) {
		check := c.newSessionCheck(t)
		s := c.start(t, chainOf(hop).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()
		check.nothingRemains()
	})
	t.Run("end", func(t *testing.T) { c.testEnd(t, hop) })
}
