package integration

import (
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/test/services"
)

// pppHop returns a hop with a PPPoE connection. The provider file of the client contains everything that is necessary.
func pppHop() object { return object{"type": "ppp", "quiet": true} }

func TestPPP(t *testing.T) {
	c := newPalliumClient(t, services.PPPoE, services.SOCKS)
	server := c.lab.PPPoE
	hop := pppHop()

	t.Run("egress", func(t *testing.T) {
		c.testPPPoE(t, chainOf(hop), func(s clientSession, own netip.Addr) {
			s.last(t).expectSeenAs(t, public4, own)
			s.last(t).expectRejected(t, public6)
			c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "https://"+public4).expect(t, 0, own.String(), "")
			c.testDownload(t, s, 5<<20)
			if out := s.exec(t, 1, "ip -oneline link show previous"); !strings.Contains(out, " mtu 1492 ") {
				t.Errorf("the packets of programs can be too large for the connection: %s", out)
			}
			// The network interface at the line is only for PPPoE.
			if out := s.exec(t, 0, "ip -oneline address show dev "+server.Interface); out != "" {
				t.Errorf("the network interface has an address: %s", out)
			}
			if out := s.exec(t, 0, "ip -oneline link show dev "+server.Interface); !strings.Contains(out, "NOARP") {
				t.Errorf("the network interface reveals addresses: %s", out)
			}
		})
	})
	t.Run("dns", func(t *testing.T) {
		c.testPPPoE(t, chainOf(hop), func(s clientSession, own netip.Addr) {
			if got, want := s.exec(t, 1, "cat /etc/resolv.conf"), "nameserver "+server.DNS.String(); got != want {
				t.Errorf("resolv.conf contains %q, want %q", got, want)
			}
			before := len(c.lab.DNS.Queries())
			c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "http://"+services.WebIPv4Name).expect(t, 0, own.String(), "")
			queries := c.lab.DNS.Queries()[before:]
			for _, query := range queries {
				if query.Protocol != "udp" || query.Server != server.DNS || query.Client.Addr() != own {
					t.Errorf("unexpected query: %v", query)
				}
			}
			if len(queries) == 0 {
				t.Error("the DNS server has not got any query")
			}
		})
	})
	t.Run("second_hop", func(t *testing.T) {
		socks := socksHop(c.lab, c.lab.SOCKS.IPv4)
		c.testPPPoE(t, chainOf(hop, socks), func(s clientSession, _ netip.Addr) {
			s.last(t).expectSeenAs(t, public4, c.lab.SOCKS.IPv4)
			s.last(t).expectSeenAs(t, public6, c.lab.SOCKS.IPv6)
		})
	})
	t.Run("provider", func(t *testing.T) { c.testPPPProviders(t) })
	t.Run("existing_connection", func(t *testing.T) { c.testExistingPPP(t, hop) })
	t.Run("interruption", func(t *testing.T) { c.testPPPInterruption(t) })
	t.Run("removal", func(t *testing.T) { c.testPPPRemoval(t, hop) })
	t.Run("errors", func(t *testing.T) { c.testPPPErrors(t, hop) })
	t.Run("messages", func(t *testing.T) {
		s := c.start(t, chainOf(hop.with("quiet", false)).String())
		s.end()
		if text := s.text(); !strings.Contains(text, "local  IP address ") || strings.Contains(text, "Terminating") || strings.Contains(text, server.Password) {
			t.Errorf("got the messages %q, want those before the start of the session", text)
		}
	})
	t.Run("capture", func(t *testing.T) {
		directory := c.ownDir(t)
		console := c.command("debug", "--pyshell")
		console.Dir = directory
		profile := filepath.Join(directory, "profile.json")
		writeFile(t, profile, `{"network": `+chainOf(hop).String()+`, "run": {"command": "curl -sS --max-time 60 http://`+public4+`"}}`)
		if got := runCommand(t, console, "capture "+profile+" packets\n"); got.status != 0 || got.stderr != "" {
			t.Fatalf("got %+v", got)
		}
		packets, err := exec.Command("tcpdump", "-n", "-r", directory+"/packets/0-ppp0.pcap", "tcp port 80 and host "+public4).Output()
		if err != nil || !strings.Contains(string(packets), "HTTP/1.1 200 OK") {
			t.Errorf("the recording contains these packets (%v):\n%s", err, packets)
		}
	})
	t.Run("cleanup", func(t *testing.T) {
		check := c.newSessionCheck(t)
		s := c.start(t, chainOf(hop).String())
		// The process of the server needs some time to end.
		for _, id := range c.pppConnections(t) {
			for _, process := range takeSnapshot(t)[processes] {
				if strings.HasPrefix(process, fmt.Sprint(id, " ")) {
					check.before[processes] = append(check.before[processes], process)
				}
			}
		}
		s.end()
		check.nothingRemains()
		// The provider also knows that the connection has ended.
		eventually(t, func() error {
			if connections := c.pppConnections(t); len(connections) > 0 {
				return fmt.Errorf("the server still has connections: %v", connections)
			}
			return nil
		})
	})
	t.Run("end", func(t *testing.T) { c.testEnd(t, hop) })
}

// pppAddress returns the address of the PPPoE connection of a session.
func (s clientSession) pppAddress(t *testing.T) netip.Addr {
	t.Helper()
	text := s.exec(t, 0, "ip -4 -oneline address show dev ppp0 | tr -s ' ' | cut -d ' ' -f 4")
	address, err := netip.ParseAddr(text)
	if err != nil || !s.client.lab.PPPoE.Network.Contains(address) {
		t.Fatalf("the PPPoE connection has the address %q, want one in %s", text, s.client.lab.PPPoE.Network)
	}
	return address
}

// pppConnections returns the IDs of the server's processes for its connections.
func (c palliumClient) pppConnections(t *testing.T) []int {
	t.Helper()
	connections, err := c.lab.PPPoE.Connections()
	if err != nil {
		t.Fatal(err)
	}
	return connections
}

// testPPPoE calls a function during a session with a PPPoE connection, and passes the address of the connection. It checks
// that the client sends nothing outside of the connection.
func (c palliumClient) testPPPoE(t *testing.T, network object, run func(s clientSession, own netip.Addr)) {
	t.Helper()
	c.expectRestored(t)
	capture := c.lab.Capture(t)
	s := c.start(t, network.String())
	run(s, s.pppAddress(t))
	s.end()
	if text := s.text(); text != "ready\n" {
		t.Errorf("got the messages %q", text)
	}
	capture.CheckPPPoE(t)
}

// writeProvider creates a file with options for pppd until the end of the test, and returns a hop that uses it.
func (c palliumClient) writeProvider(t *testing.T, name, content string) object {
	t.Helper()
	path := "/etc/ppp/peers/" + name
	c.shell(t, "cat > "+path+" << 'END'\n"+content+"\nEND")
	t.Cleanup(func() { c.shell(t, "rm "+path) })
	return pppHop().with("provider", name)
}

// testPPPProviders uses different files with the options for a provider.
func (c palliumClient) testPPPProviders(t *testing.T) {
	server := c.lab.PPPoE
	user := fmt.Sprintf("\nuser %q\nnoauth\n", server.Username)
	// The administrator can protect the default route of the host with an option that applies to all connections.
	c.shell(t, "cp -p /etc/ppp/options /etc/ppp/options.saved; echo nodefaultroute >> /etc/ppp/options")
	defer c.shell(t, "mv /etc/ppp/options.saved /etc/ppp/options")
	password := fmt.Sprintf("password %q\n", server.Password)
	for name, hop := range map[string]object{
		"prefix":          c.writeProvider(t, "prefix", "nodefaultroute\nplugin pppoe.so\nnic-"+server.Interface+user+password),
		"own line":        c.writeProvider(t, "own-line", "plugin rp-pppoe.so\n"+server.Interface+user+"unit 7"),
		"device":          c.writeProvider(t, "device", "plugin rp-pppoe.so"+user+server.Interface).with("device", server.Interface),
		"another device":  c.writeProvider(t, "another", "plugin rp-pppoe.so nic-dsl7"+user).with("device", server.Interface),
		"missing device":  c.writeProvider(t, "old", "plugin rp-pppoe.so"+user+"enp0s99").with("device", server.Interface),
		"only in profile": c.writeProvider(t, "plugin-only", "plugin rp-pppoe.so"+user).with("device", server.Interface),
		"program":         c.writeProvider(t, "program", "pty \"pppoe -I "+server.Interface+"\""+user).with("device", server.Interface),
	} {
		s := c.start(t, chainOf(hop).String())
		if got, err := s.last(t).seenAs(public4, connectTimeout); err != nil || !server.Network.Contains(netip.MustParseAddr(got)) {
			t.Errorf("%s: a server sees the address %q (%v), want one in %s", name, got, err, server.Network)
		}
		if name == "prefix" { // pppd sees a copy of this file.
			expectProtected(t, server.Password, c.sessions(t))
		}
		s.end()
	}
}

// testExistingPPP checks that a session does not disturb the connection of the host, and gets another address.
func (c palliumClient) testExistingPPP(t *testing.T, hop object) {
	server := c.lab.PPPoE
	host := startProcess(t, c.program("pppd", "call", server.Provider, "nodetach", "nodefaultroute", "noreplacedefaultroute"), nil)
	t.Cleanup(func() {
		host.signal(unix.SIGTERM)
		host.wait()
	})
	host.waitForText("primary   DNS address")
	state := func() string {
		return c.shell(t, `
			ping -q -c 1 -W 20 -I ppp0 100.64.0.1 > /dev/null; ip -4 -oneline address show dev ppp0
			cat /run/ppp0.pid; echo "$(ls -l /run/ppp* /etc/ppp/resolv.conf)"; cat /etc/ppp/resolv.conf`)
	}
	before := state()
	c.testPPPoE(t, chainOf(hop), func(s clientSession, own netip.Addr) {
		if strings.Contains(before, " "+own.String()+" ") {
			t.Errorf("the session has the same address as the host: %s", own)
		}
		s.last(t).expectSeenAs(t, public4, own)
		if during := state(); during != before {
			t.Errorf("the state of the host has changed from\n%s\nto\n%s", before, during)
		}
	})
	if after := state(); after != before {
		t.Errorf("the state of the host has changed from\n%s\nto\n%s after the end", before, after)
	}
	c.expectSeenAs(t, public4, c.lab.Client.IPv4)
}

// testPPPInterruption checks that pppd restores the connection after its end if this is what the user wants.
func (c palliumClient) testPPPInterruption(t *testing.T) {
	server := c.lab.PPPoE
	hop := c.writeProvider(t, "persistent", fmt.Sprintf("plugin rp-pppoe.so %s\nuser %q\nnoauth\npersist\nholdoff 5\nmaxfail 0", server.Interface, server.Username))
	c.testPPPoE(t, chainOf(hop), func(s clientSession, own netip.Addr) {
		s.last(t).expectSeenAs(t, public4, own)
		expectServer := func(server string) {
			t.Helper()
			eventually(t, func() error {
				if got := s.exec(t, 1, "cat /etc/resolv.conf"); got != "nameserver "+server {
					return fmt.Errorf("resolv.conf contains %q, want the server %s", got, server)
				}
				return nil
			})
		}
		expectServer(server.DNS.String())
		s.exec(t, 0, "echo nameserver 9.9.9.9 > /etc/ppp/resolv.conf") // as if the provider had sent another one
		expectServer("9.9.9.9")
		for _, id := range c.pppConnections(t) {
			kill(t, id, unix.SIGTERM)
		}
		eventually(t, func() error {
			if out := s.exec(t, 0, "ip -oneline link show type ppp"); out != "" {
				return fmt.Errorf("the connection still exists: %s", out)
			}
			return nil
		})
		s.last(t).expectRejected(t, public4) // The traffic does not leave in another way.
		eventually(t, func() error {
			if out := s.exec(t, 0, "ip route show default"); !strings.HasPrefix(out, "default dev ppp0") {
				return fmt.Errorf("the connection does not exist any more: %q", out)
			}
			return nil
		})
		s.last(t).expectSeenAs(t, public4, s.pppAddress(t))
		expectServer(server.DNS.String()) // because pppd has written the file again
	})
}

// testPPPRemoval ends pppd during a session.
func (c palliumClient) testPPPRemoval(t *testing.T, hop object) {
	end := func(t *testing.T, network object, message string) clientSession {
		t.Helper()
		s := c.start(t, network.String())
		s.last(t).expectSeenAs(t, public4, s.pppAddress(t))
		kill(t, s.program(t, 0, "pppd"), unix.SIGKILL)
		s.waitForText("The hop does not work any more, so its traffic " + message + " hop=0 reason=\"pppd has ended: signal: killed")
		return s
	}
	t.Run("kill switch", func(t *testing.T) {
		capture := c.lab.Capture(t)
		s := end(t, chainOf(hop), "is blocked.")
		for _, server := range []string{public4, public6, c.lab.SOCKS.IPv4.String(), c.lab.PPPoE.DNS.String()} {
			s.last(t).expectRejected(t, server)
		}
		s.end()
		capture.CheckPPPoE(t)
	})
	t.Run("no kill switch", func(t *testing.T) {
		s := end(t, chainOf(hop).with("kill_switch", false), "bypasses it.")
		s.last(t).expectSeenAs(t, public4, c.lab.Client.IPv4)
		s.last(t).expectRejected(t, public6) // This would reveal the address of the client even before the end of pppd.
	})
}

func (c palliumClient) testPPPErrors(t *testing.T, hop object) {
	server := c.lab.PPPoE
	user := fmt.Sprintf("\nuser %q\nnoauth\n", server.Username)
	c.shell(t, "ip link add dsl7 type dummy")
	defer c.shell(t, "ip link delete dsl7")
	const prefix = "Error: cannot set up hop 0 (ppp): "
	check := c.newSessionCheck(t)
	for _, test := range []struct {
		hop     object
		message string // the beginning
		detail  string // a part of what pppd has written
	}{
		{hop: hop.with("provider", "missing"),
			message: "cannot read the options for the PPP connection: open /etc/ppp/peers/missing: no such file or directory\n"},
		{hop: c.writeProvider(t, "incomplete", "plugin rp-pppoe.so"+user),
			message: "the file /etc/ppp/peers/incomplete does not contain the network interface for the connection. Set the property \"device\"\n"},
		{hop: hop.with("device", "dsl6"), message: "there is no network interface with the name \"dsl6\"\n"},
		{hop: hop.with("device", "dsl7"), message: "the network interface dsl7 is not active\n"},
		{hop: hop.with("device", "lo"), message: "cannot create another network interface at the network of lo: "},
		{hop: c.writeProvider(t, "rejected", "plugin rp-pppoe.so "+server.Interface+"\nuser mallory\npassword wrong\nnoauth"),
			message: "pppd has ended: exit status 19\n", detail: "CHAP authentication failed"},
		{hop: c.writeProvider(t, "invalid", "plugin rp-pppoe.so "+server.Interface+"\nnot-an-option"),
			message: "pppd has ended: exit status 2\n", detail: "unrecognized option 'not-an-option'"},
		// Nobody answers in the other network.
		{hop: hop.with("device", "eth0").with("timeout", 2), message: "pppd has not established the connection within 2s\n"},
	} {
		got := c.pallium(t, "run", newProfile(t, chainOf(test.hop).String()))
		if got.status != 1 || got.stdout != "" || !strings.HasPrefix(got.stderr, prefix+test.message) || !strings.Contains(got.stderr, test.detail) {
			t.Errorf("got %+v for %v, want the error %q with %q", got, test.hop, prefix+test.message, test.detail)
		}
		if strings.Contains(got.stderr, "wrong") {
			t.Errorf("the message contains the password: %s", got.stderr)
		}
	}
	check.nothingRemains()

	late := newProfile(t, chainOf(object{"type": "dummy"}, hop).String())
	c.pallium(t, "run", late).expect(t, 1, "", "Error: invalid profile "+late+": network.chain[1]: a PPP hop must be the first hop of a chain\n")
	first := newProfile(t, chainOf(hop).String())
	c.asTester(t).pallium(t, "run", first).expect(t, 1, "", "Error: invalid profile "+first+": network.chain[0]: a PPP hop requires root privileges\n")
}
