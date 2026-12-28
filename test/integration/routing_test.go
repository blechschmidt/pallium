package integration

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"github.com/blechschmidt/pallium/internal/terminal"
	"github.com/blechschmidt/pallium/test/docs"
	"github.com/blechschmidt/pallium/test/services"
	"github.com/blechschmidt/pallium/test/vm/guard"
)

// The following tests route the traffic of other programs than those of a session through this session: that of the whole
// system, or that of a virtual machine. [TestBridge] contains the details.

// everything are the routes that lead all traffic of a system to a bridge.
var everything = []string{"0.0.0.0/0", "::/0"}

// onThisMachine returns a client that runs pallium as root on the virtual machine itself. The client of the lab is its
// router. Therefore, the servers see the address of this client if a connection bypasses the session.
func (c palliumClient) onThisMachine(t *testing.T) palliumClient {
	t.Helper()
	guard.RequireRebootTimer(t)
	useRouter(t, thisMachine, c.host)
	c.host, c.isThisMachine = thisMachine, true
	return c
}

// TestSystemRouting routes all traffic of the virtual machine through a session.
func TestSystemRouting(t *testing.T) {
	guard.RequireRebootTimer(t)
	router := newPalliumClient(t, services.SOCKS, services.OpenVPN, services.Tor)
	c := router.onThisMachine(t)
	lab, server, tor := c.lab, c.lab.OpenVPN, object{"type": "tor", "quiet": true}
	// Tor needs the settings for the network of the lab here, too.
	installFile(t, lab.Tor.ConfigFile, router.shell(t, "cat "+lab.Tor.ConfigFile))
	withRoutes := func(network object, routes ...string) object { return network.with("bridge", object{"routes": routes}) }

	expectNormal := func(t *testing.T) {
		t.Helper()
		c.expectSeenAs(t, public4, lab.Client.IPv4)
		c.expectSeenAs(t, public6, lab.Client.IPv6)
		if err := connectToBeacon(); err != nil {
			t.Errorf("the local network does not work: %v", err)
		}
	}
	run := func(name string, test func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			expectNormal(t)
			c.expectRestored(t)
			test(t)
			expectNormal(t)
		})
	}
	// The first two are the tests test_bridge_ipv4 and test_bridge_ipv6 of the Python version.
	run("ipv4", func(t *testing.T) {
		network := withRoutes(chainOf(openVPNHop(server.UDP)), "0.0.0.0/0")
		c.testSystemRouting(t, router.host, network, server.Addresses, server.IPv4, public4)
	})
	run("ipv6", func(t *testing.T) {
		network := withRoutes(chainOf(openVPNHop(server.UDP)), "::/0")
		c.testSystemRouting(t, router.host, network, server.Addresses, server.IPv4, public6)
	})
	run("chain", func(t *testing.T) {
		network := withRoutes(chainOf(socksHop(lab, lab.SOCKS.IPv4), tor, openVPNHop(server.TCP)), everything...)
		c.testSystemRouting(t, router.host, network, server.Addresses, lab.SOCKS.IPv4, public4, public6)
	})
	run("tor", func(t *testing.T) { c.testSystemThroughTor(t, withRoutes(chainOf(tor), everything...)) })
	run("kill_switch", func(t *testing.T) {
		c.testSystemKillSwitch(t, withRoutes(chainOf(openVPNHop(server.UDP)), everything...))
	})
	run("warnings", c.testBypassWarnings)
}

// testBypassWarnings checks that the user learns about traffic that does not use the bridge although its routes lead to the internet.
func (c palliumClient) testBypassWarnings(t *testing.T) {
	c.logLevel = "WARNING"
	resolvConf := filepath.Join(t.TempDir(), "resolv.conf")
	writeFile(t, resolvConf, "nameserver 192.168.1.1\nnameserver "+public4+"\n")
	const local = "does not use the bridge for its DNS server"
	for _, test := range []struct{ routes, want []string }{
		{everything, []string{local, "192.168.1.1"}},
		{everything[:1], []string{"The IPv6 traffic of the system does not use the bridge", "::/0", local, "192.168.1.1"}},
		{everything[1:], []string{"The IPv4 traffic of the system does not use the bridge", "0.0.0.0/0", local, "192.168.1.1", local, public4}},
		{[]string{public4 + "/32"}, nil},
	} {
		profile := object{"network": object{"bridge": object{"routes": test.routes}}}.String()
		arguments := append([]string{"--mount", "sh", "-ec", `mount --bind "$0" "$(realpath /etc/resolv.conf)"; exec "$@"`, resolvConf},
			c.command("exec", "--one-shot", profile, "true").Args...)
		got := runCommand(t, exec.Command("unshare", arguments...), "")
		pattern := "(?s)^"
		for _, text := range test.want {
			pattern += ".*" + regexp.QuoteMeta(text)
		}
		if lines := strings.Count(got.stderr, "\n"); got.status != 0 || !regexp.MustCompile(pattern).MatchString(got.stderr) || lines != len(test.want)/2 {
			t.Errorf("%v: got %+v, want messages that contain %q", test.routes, got, test.want)
		}
	}
}

// installFile creates a file of the system that does not exist yet. It disappears at the end of the test.
func installFile(t *testing.T, path, content string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Fatalf("%s exists already", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(path) })
	writeFile(t, path, content)
}

// webURL returns the address of a page on the web server with the given IP address.
func webURL(server, path string) string {
	return "http://" + netip.AddrPortFrom(netip.MustParseAddr(server), 80).String() + path
}

// sameVersion returns the address that has the same IP version as the given one.
func sameVersion(address string, addresses services.Addresses) netip.Addr {
	if netip.MustParseAddr(address).Is6() {
		return addresses.IPv6
	}
	return addresses.IPv4
}

// testSystemRouting checks that all programs of the system use the chain of a session. The addresses are those at the end
// of the chain, of its first server, and of web servers for each IP version to which the bridge has a route.
func (c palliumClient) testSystemRouting(
	t *testing.T, router host, network object, exit services.Addresses, first netip.Addr, webServers ...string,
) {
	t.Helper()
	visit := func(server string) streams { // as if somebody on the internet had logged in to the system
		t.Helper()
		if netip.MustParseAddr(server).Is6() {
			return openStreams(t, router, visitor6, c.host, "fd64::2")
		}
		return openStreams(t, router, visitor4, c.host, "100.64.0.2")
	}
	var existing []streams
	for _, server := range webServers {
		existing = append(existing, visit(server))
	}
	capture := c.lab.Capture(t)
	s := c.start(t, network.String())
	for i, server := range webServers {
		want := sameVersion(server, exit)
		s.last(t).expectSeenAs(t, server, want)
		c.expectSeenAs(t, server, want)
		// The programs do not know that large packets have to become smaller for the tunnels.
		if out := c.shell(t, `curl -sSf --max-time 60 `+webURL(server, "/download/3000000")+` | wc -c
			head -c 300000 /dev/zero | curl -sSf --max-time 60 --data-binary @- `+webURL(server, "/upload")); out != "3000000\n300000" {
			t.Errorf("the programs have transferred these numbers of bytes: %q", out)
		}
		// Other protocols take the same way.
		before := len(c.lab.DNS.Queries())
		if out := c.shell(t, "dig +short +tries=2 +timeout=10 @"+server+" "+services.WebName); out != c.lab.Web.IPv4.String() {
			t.Errorf("the DNS server %s has answered %q", server, out)
		}
		queries := c.lab.DNS.Queries()[before:]
		for _, query := range queries {
			if query.Client.Addr() != want {
				t.Errorf("unexpected query, want one from %s: %v", want, query)
			}
		}
		if len(queries) == 0 {
			t.Error("the DNS server has not got any query")
		}
		c.shell(t, "ping -q -c 1 -W 20 "+server)

		// The system can still be reached, also through connections that are older than the session.
		existing[i].expectAlive(t)
		visit(server).expectAlive(t)
	}
	if err := connectToBeacon(); err != nil {
		t.Errorf("the local network does not work: %v", err)
	}
	s.end()
	capture.CheckLeaks(t, first)
}

// testSystemThroughTor routes everything through Tor, which only supports TCP. All other packets have to stay inside.
func (c palliumClient) testSystemThroughTor(t *testing.T, network object) {
	exit := c.lab.Tor.Exit
	capture := c.lab.Capture(t)
	s := c.start(t, network.String())
	c.expectSeenAs(t, public4, exit.IPv4)
	c.expectSeenAs(t, public6, exit.IPv6)
	c.shell(t, `for server in `+public4+` `+public6+`; do
		if ping -q -c 1 -W 2 $server; then exit 1; fi
		echo text | timeout 2 nc -u -w 1 $server 123 || true
	done`)
	s.end()
	var entries []netip.Addr
	for _, entry := range c.lab.Tor.Entries {
		entries = append(entries, entry.IPv4)
	}
	capture.CheckLeaksToAny(t, entries...)
}

// testSystemKillSwitch checks that the traffic of the system does not fall back to the normal way when a hop fails.
func (c palliumClient) testSystemKillSwitch(t *testing.T, network object) {
	exit := c.lab.OpenVPN.Addresses
	capture := c.lab.Capture(t)
	s := c.start(t, network.String())
	c.expectSeenAs(t, public4, exit.IPv4)
	c.expectSeenAs(t, public6, exit.IPv6)
	kill(t, s.program(t, 0, "openvpn"), syscall.SIGKILL)
	s.waitForText("The hop does not work any more, so its traffic is blocked.")
	c.expectUnreachable(t, public4+":80")
	c.expectUnreachable(t, "["+public6+"]:80")
	c.shell(t, `for server in `+public4+` `+public6+`; do
		if ping -q -c 1 -W 2 $server; then exit 1; fi
		if dig +tries=1 +timeout=2 @$server `+services.WebName+`; then exit 1; fi
	done`)
	if err := connectToBeacon(); err != nil {
		t.Errorf("the local network does not work: %v", err)
	}
	s.end()
	capture.CheckLeaks(t, c.lab.OpenVPN.IPv4)
}

// TestVPNBridge connects a virtual machine with the bridge of a session that uses a VPN. These are the tests test_bridge_dhcp,
// test_bridge_dhcp_dns and test_bridge_eth of the Python version.
func TestVPNBridge(t *testing.T) {
	c := newPalliumClient(t, services.OpenVPN)
	server := c.lab.OpenVPN
	hop, own := openVPNHop(server.UDP), server.UDP.DNS.IPv4
	for name, test := range map[string]struct {
		hop, bridge object
		dns         netip.Addr
	}{
		"dhcp":       {hop, object{"name": "pmtestbri", "dhcp": true}, own},
		"dhcp_dns":   {hop.with("dns", []string{public4}), object{"name": "pmtestbri", "dhcp": true}, netip.MustParseAddr(public4)},
		"eth_bridge": {hop, object{"dhcp": true, "eth_bridge": object{"devices": []string{"tap0"}}}, own},
	} {
		t.Run(name, func(t *testing.T) {
			m, usesTap := newMachine(t), test.bridge["eth_bridge"] != nil
			if usesTap {
				addTap(t, c.host, m)
			}
			c.expectRestored(t)
			capture := c.lab.Capture(t)
			s := c.start(t, chainOf(test.hop).with("bridge", test.bridge).String())
			if !usesTap {
				c.attach(t, "pmtestbri", m)
			}
			if got := m.configure(t); got != test.dns.String() {
				t.Errorf("the DHCP server announces the DNS server %q, want %s", got, test.dns)
			}
			m.waitForIPv6(t)
			m.expectSeenAs(t, public4, server.IPv4)
			m.expectSeenAs(t, public6, server.IPv6)
			c.testNamesOf(t, m, server.Addresses, test.dns)
			capture.CheckLeaks(t, server.IPv4)
			// Without a route, the bridge is only for the virtual machine.
			c.expectSeenAs(t, public4, c.lab.Client.IPv4)
			c.expectSeenAs(t, public6, c.lab.Client.IPv6)
			s.end()
			m.expectUnreachable(t, public4+":80")
		})
	}
}

// testNamesOf checks that a virtual machine can look up names, and that only the given server gets its queries, which have to
// come from the end of the chain.
func (c palliumClient) testNamesOf(t *testing.T, m machine, exit services.Addresses, server netip.Addr) {
	t.Helper()
	before := len(c.lab.DNS.Queries())
	for name, want := range map[string]netip.Addr{services.WebIPv4Name: exit.IPv4, services.WebIPv6Name: exit.IPv6} {
		if out := m.shell(t, "curl -sS --max-time 60 http://"+name); out != want.String() {
			t.Errorf("%s sees the address %q, want %s", name, out, want)
		}
	}
	queries := c.lab.DNS.Queries()[before:]
	for _, query := range queries {
		if query.Server != server || c.lab.Client.Contains(query.Client.Addr().String()) {
			t.Errorf("unexpected query, want one to %s: %v", server, query)
		}
	}
	if len(queries) == 0 {
		t.Error("the DNS server has not got any query")
	}
}

// TestVMBehindTor uses the documented profile for a virtual machine behind Tor. A set of namespaces stands for the virtual
// machine. It uses the bridge in the same way as virtualization software.
func TestVMBehindTor(t *testing.T) {
	c := newPalliumClient(t, services.Tor)
	profile, err := docs.Profile("../..", "doc/examples.md: Running a virtual machine behind Tor")
	if err != nil {
		t.Fatal(err)
	}
	path := c.addProfile(t, "torvm", profile)
	exit := c.lab.Tor.Exit
	var entries []netip.Addr
	for _, entry := range c.lab.Tor.Entries {
		entries = append(entries, entry.IPv4)
	}
	c.expectRestored(t)
	capture, queries := c.lab.Capture(t), len(c.lab.DNS.Queries())

	// The profile does not contain any command, so the user gets a shell.
	u := newTerminalUser(t, terminal.Size{Rows: 24, Columns: 80})
	s := clientSession{c, path, startProcess(t, c.command("run", "torvm"), u.use)}
	t.Cleanup(s.end)
	u.expect("Bootstrapped 100%")
	u.enter("echo \"ready $((1 + 1))\"\r")
	u.expect("ready 2")

	m := newMachine(t)
	c.attach(t, "torbr", m)
	m.configure(t)
	m.waitForIPv6(t)
	m.expectSeenAs(t, public4, exit.IPv4)
	m.expectSeenAs(t, public6, exit.IPv6)
	if out := m.shell(t, "curl -sS --max-time 60 http://check.torproject.org/api/ip"); !strings.Contains(out, `"IsTor":true`) {
		t.Errorf("the website of the Tor project has answered %q", out)
	}
	if out := m.shell(t, "wget -q -O - http://"+c.lab.Tor.Onion); out != "127.0.0.1" {
		t.Errorf("the onion service has answered %q", out)
	}
	// Tor only supports TCP. Everything else has to stay inside, whatever the virtual machine sends.
	m.shell(t, `for server in `+public4+` `+public6+` `+c.lab.DNS.Provider.IPv4.String()+`; do
		if ping -q -c 1 -W 2 $server; then exit 1; fi
		echo text | timeout 2 nc -u -w 1 $server 123 || true
	done`)
	c.expectQueriesFromTor(t, queries)

	// If the hop fails, the virtual machine does not get another way to the internet.
	kill(t, s.program(t, 0, "tor"), syscall.SIGKILL)
	u.expect("The hop does not work any more, so its traffic is blocked.")
	m.expectUnreachable(t, public4+":80")
	m.expectUnreachable(t, "["+public6+"]:80")
	m.shell(t, "if timeout 20 getent hosts "+services.WebName+"; then exit 1; fi")
	capture.CheckLeaksToAny(t, entries...)

	// All of this does not affect the host.
	c.expectSeenAs(t, public4, c.lab.Client.IPv4)
	c.expectSeenAs(t, public6, c.lab.Client.IPv6)

	u.enter("exit\r")
	if status := s.wait(); status != 0 {
		t.Errorf("got the status %d", status)
	}
	if out := c.shell(t, "ip link show torbr 2>&1 || true"); !strings.Contains(out, "does not exist") {
		t.Errorf("the bridge still exists:\n%s", out)
	}
}
