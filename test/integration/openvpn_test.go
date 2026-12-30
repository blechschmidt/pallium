package integration

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/terminal"
	"github.com/blechschmidt/pallium/test/services"
)

// openVPNHop returns a hop that connects to one of the servers. In most tests, the messages of openvpn would only be a
// nuisance.
func openVPNHop(tunnel services.OpenVPNTunnel) object {
	return object{"type": "openvpn", "config": tunnel.ConfigFile, "quiet": true}
}

// changedOpenVPNHop does the same with a changed configuration. The arguments are pairs of a line and its replacement.
func (c palliumClient) changedOpenVPNHop(t *testing.T, tunnel services.OpenVPNTunnel, changes ...string) object {
	t.Helper()
	content := readFile(t, tunnel.ConfigFile)
	for pair := range slices.Chunk(changes, 2) {
		if strings.Count(content, pair[0]+"\n") != 1 {
			t.Fatalf("the configuration does not contain the line %q once", pair[0])
		}
		content = strings.Replace(content, pair[0]+"\n", pair[1]+"\n", 1)
	}
	return openVPNHop(tunnel).with("config", c.writeOwn(t, "client.ovpn", content))
}

func TestOpenVPN(t *testing.T) {
	newPalliumClient(t, services.OpenVPN, services.SOCKS, services.HTTPProxy, services.WireGuard).forEachUser(t, testOpenVPN)
}

func testOpenVPN(t *testing.T, c palliumClient) {
	server, client := c.lab.OpenVPN, c.lab.Client.Addresses
	hop := openVPNHop(server.UDP)
	const size = 5 << 20
	const remote = "remote 198.51.100.40 1194"
	login := openVPNHop(server.UserPass).with("username", server.Username).with("password", server.Password)
	http := httpHop(c.lab, c.lab.HTTPProxy.IPv4).with("dns", []string{public4})

	t.Run("udp", func(t *testing.T) { c.testEgress(t, chainOf(hop), server.Addresses, server.IPv4, size) })
	t.Run("tcp", func(t *testing.T) {
		c.testEgress(t, chainOf(openVPNHop(server.TCP)), server.Addresses, server.IPv4, size)
	})
	t.Run("ipv6", func(t *testing.T) { // to the server
		hop := c.changedOpenVPNHop(t, server.UDP, remote, "remote 2001:db8:198::40 1194")
		c.testExit(t, chainOf(hop), server.Addresses, server.IPv6)
	})
	t.Run("server_name", func(t *testing.T) {
		named := c.changedOpenVPNHop(t, server.UDP, remote, "remote openvpn.test 1194")
		s := c.start(t, chainOf(named).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()

		// The provider of the client must not get to know the name of the second server.
		c.expectRestored(t)
		before := len(c.lab.DNS.Queries())
		capture := c.lab.Capture(t)
		s = c.start(t, chainOf(socksHop(c.lab, c.lab.SOCKS.IPv4).with("dns", []string{public4}), named).String())
		s.last(t).expectSeenAs(t, public6, server.IPv6)
		s.end()
		capture.CheckLeaks(t, c.lab.SOCKS.IPv4)
		queries := c.lab.DNS.Queries()[before:]
		for _, query := range queries {
			if query.Name != "openvpn.test" || query.Server.String() != public4 || !c.lab.SOCKS.Contains(query.Client.Addr().String()) {
				t.Errorf("unexpected query: %v", query)
			}
		}
		if len(queries) == 0 {
			t.Error("nobody has asked for the name")
		}
	})
	t.Run("pushed_dns", func(t *testing.T) {
		c.testPrivateNames(t, chainOf(hop), server.UDP.DNS, server.Addresses, server.IPv4)
	})
	t.Run("custom_dns", func(t *testing.T) {
		c.testLookups(t, chainOf(hop.with("dns", []string{public4})), server.Addresses, server.IPv4, func(query services.Query) bool {
			return query.Protocol == "udp" && query.Server.String() == public4 && server.Contains(query.Client.Addr().String())
		}, func(s clientSession) {
			if got := s.exec(t, -1, "cat /etc/resolv.conf"); got != "nameserver "+public4 {
				t.Errorf("resolv.conf contains %q", got)
			}
		})
	})
	t.Run("password", func(t *testing.T) {
		c := c
		c.logLevel = "DEBUG"
		s := c.start(t, chainOf(login.with("quiet", false)).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.last(t).expectSeenAs(t, public6, server.IPv6)
		expectSecret(t, server.Password, c.sessions(t))
		s.end()
		if text := s.text(); !strings.Contains(text, "the session is ready") || strings.Contains(text, server.Password) {
			t.Errorf("got the messages %s, want those with details, but not the password", text)
		}
	})
	t.Run("messages", func(t *testing.T) {
		// The user sees the messages of openvpn during the start, but they do not disturb the program later.
		s := c.start(t, chainOf(hop.with("quiet", false)).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()
		if messages, output, _ := strings.Cut(s.text(), "ready\n"); !strings.Contains(messages, "Initialization Sequence Completed\n") || output != "" {
			t.Errorf("got the messages %q before the start of the program, and %q after it", messages, output)
		}
	})
	t.Run("questions", func(t *testing.T) { c.testOpenVPNQuestions(t) })

	t.Run("ipv4_route_only", func(t *testing.T) {
		s := c.start(t, chainOf(hop).with("routes", []string{"0.0.0.0/0"}).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.last(t).expectUnreachable(t, "["+public6+"]:80")
	})
	t.Run("route_only", func(t *testing.T) {
		// Only some networks are behind the tunnel. The server does not provide any DNS server.
		split := openVPNHop(server.RouteOnly)
		capture := c.lab.Capture(t)
		s := c.start(t, chainOf(split).String())
		s.last(t).expectSeenAs(t, reserved4, server.IPv4)
		s.last(t).expectSeenAs(t, reserved6, server.IPv6)
		for _, address := range []string{public4, public6, server.IPv4.String()} {
			s.last(t).expectRejected(t, address)
		}
		if got := s.exec(t, 1, "cat /etc/resolv.conf"); got != "" {
			t.Errorf("resolv.conf contains %q", got)
		}
		s.end()
		capture.CheckLeaks(t, server.IPv4)

		s = c.start(t, chainOf(split).with("kill_switch", false).String())
		for address, want := range map[string]netip.Addr{
			reserved4: server.IPv4, reserved6: server.IPv6, public4: client.IPv4, public6: client.IPv6,
		} {
			s.last(t).expectSeenAs(t, address, want)
		}
		s.exec(t, 1, `getent hosts "$1"`, services.WebName) // The DNS servers of the host still work.
	})
	t.Run("only_ipv4", func(t *testing.T) {
		// The tunnel does not support IPv6, so the IPv6 address of the user must remain secret.
		hop := c.changedOpenVPNHop(t, server.UDP, "client", "client\npull-filter ignore \"ifconfig-ipv6\"\npull-filter ignore \"route-ipv6\"\n"+
			"pull-filter ignore \"redirect-gateway\"\nredirect-gateway def1")
		for _, killSwitch := range []bool{true, false} {
			capture := c.lab.Capture(t)
			s := c.start(t, chainOf(hop).with("kill_switch", killSwitch).String())
			s.last(t).expectSeenAs(t, public4, server.IPv4)
			s.last(t).expectRejected(t, public6)
			s.end()
			capture.CheckLeaks(t, server.IPv4)
		}
	})
	t.Run("kill_switch", func(t *testing.T) {
		for _, killSwitch := range []bool{true, false} {
			capture := c.lab.Capture(t)
			s := c.start(t, chainOf(hop).with("kill_switch", killSwitch).String())
			s.last(t).expectSeenAs(t, public4, server.IPv4)
			// Only the programs of the hop reach the DNS servers of the client without the tunnel.
			before := len(c.lab.DNS.Queries())
			for _, address := range []netip.Addr{c.lab.DNS.Provider.IPv4, c.lab.DNS.Provider.IPv6} {
				if got := s.exec(t, 1, `dig +short "@$1" web.test`, address.String()); got != c.lab.Web.IPv4.String() {
					t.Errorf("got the answer %q from %s", got, address)
				}
			}
			for _, query := range c.lab.DNS.Queries()[before:] {
				if !server.Contains(query.Client.Addr().String()) {
					t.Errorf("a query has not used the tunnel: %v", query)
				}
			}
			s.host(t, 0).expectSeenAs(t, public4, server.IPv4) // For all other servers, they use the tunnel, too.
			message := "bypasses it."
			if killSwitch {
				message = "is blocked."
			}
			kill(t, s.program(t, 0, "openvpn"), syscall.SIGKILL)
			s.waitForText(`The hop does not work any more, so its traffic ` + message + ` hop=0 reason="openvpn has ended: signal: killed`)
			if killSwitch {
				for _, address := range []string{public4, public6, server.IPv4.String()} {
					s.last(t).expectRejected(t, address)
				}
			} else {
				s.last(t).expectSeenAs(t, public4, client.IPv4)
				s.last(t).expectSeenAs(t, public6, client.IPv6)
			}
			s.end()
			if killSwitch {
				capture.CheckLeaks(t, server.IPv4)
			}
		}
	})
	t.Run("reconnection", func(t *testing.T) { c.testOpenVPNReconnection(t) })

	t.Run("second_hop", func(t *testing.T) {
		socks := socksHop(c.lab, c.lab.SOCKS.IPv4)
		wireGuard := c.wireGuardHop(t, readFile(t, c.lab.WireGuard.ConfigFile))
		for name, test := range map[string]struct {
			hops  []object
			exit  services.Addresses
			first netip.Addr
		}{
			"after SOCKS":      {[]object{socks, hop}, server.Addresses, c.lab.SOCKS.IPv4},
			"after HTTP":       {[]object{http, openVPNHop(server.TCP)}, server.Addresses, c.lab.HTTPProxy.IPv4},
			"before HTTP":      {[]object{hop, http}, c.lab.HTTPProxy.Addresses, server.IPv4},
			"after WireGuard":  {[]object{wireGuard, hop}, server.Addresses, c.lab.WireGuard.IPv4},
			"before WireGuard": {[]object{hop, wireGuard}, c.lab.WireGuard.Addresses, server.IPv4},
		} {
			t.Run(name, func(t *testing.T) { c.testEgress(t, chainOf(test.hops...), test.exit, test.first, 1<<20) })
		}
	})

	t.Run("options", func(t *testing.T) { c.testOpenVPNOptions(t) })
	t.Run("openvpn_path", func(t *testing.T) {
		c.setPrograms(t, map[string]string{"openvpn": `echo "global $1 $2" >&2; exit 3`})
		path := filepath.Join(sharedDir(t), "own")
		writeFile(t, path, "#!/bin/sh\necho \"own $3 $4\"; exec openvpn \"$@\"\n")
		c.shell(t, "chmod 755 "+path)
		const prefix = "Error: cannot set up hop 0 (openvpn): "
		c.pallium(t, "run", newProfile(t, chainOf(hop).String())).expect(t, 1, "",
			prefix+"openvpn has ended: exit status 3\nglobal --script-security 2\n")
		s := c.start(t, chainOf(hop.with("openvpn_path", path).with("quiet", false)).String())
		s.end()
		if text := s.text(); !strings.HasPrefix(text, "own --config "+server.UDP.ConfigFile+"\n") {
			t.Errorf("got the messages %q", text)
		}
		missing := path + "-missing"
		c.pallium(t, "run", newProfile(t, chainOf(hop.with("openvpn_path", missing)).String())).expect(t, 1, "",
			fmt.Sprintf(prefix+"the program %q is needed, but it is not installed: stat %[1]s: no such file or directory\n", missing))
	})
	t.Run("timeout", func(t *testing.T) {
		silent := c.changedOpenVPNHop(t, server.UDP, remote, "remote 198.51.100.40 1").with("timeout", 2)
		begin := time.Now()
		got := c.pallium(t, "run", newProfile(t, chainOf(silent).String()))
		const want = "Error: cannot set up hop 0 (openvpn): openvpn has not connected to the server within 2s\n"
		duration := time.Since(begin)
		if got.status != 1 || !strings.HasPrefix(got.stderr, want) || !strings.Contains(got.stderr, "[AF_INET]198.51.100.40:1") || duration > 20*time.Second {
			t.Errorf("got %+v after %v, want an error that begins with %q", got, duration, want)
		}
	})
	t.Run("wrong_password", func(t *testing.T) {
		const prefix = "Error: cannot set up hop 0 (openvpn): the "
		for _, test := range []struct{ password, want string }{
			{"wrong", "server has rejected the username or the password"},
			{strings.Repeat(`"`, 256), "server has rejected the username or the password"}, // This is the longest one for openvpn.
			{strings.Repeat("x", 257), "password is too long for openvpn"},
		} {
			got := c.pallium(t, "run", newProfile(t, chainOf(login.with("password", test.password)).String()))
			got.expect(t, 1, "", prefix+test.want+"\n")
		}
	})
	t.Run("errors", func(t *testing.T) {
		const missing = `the server requires a username and a password. Set the properties "username" and "password" of the hop`
		unknown := c.changedOpenVPNHop(t, server.UDP, "nobind", "no-such-option")
		version := regexp.MustCompile(`\(2\.[0-9.]+\)`)
		check := c.newSessionCheck(t)
		for _, test := range []struct {
			network object
			hop     int
			want    string
		}{
			{chainOf(hop.with("config", "/missing")), 0, "cannot read the OpenVPN configuration: open /missing: no such file or directory"},
			{chainOf(openVPNHop(server.UserPass)), 0, missing},
			{chainOf(unknown), 0, "openvpn has ended: exit status 1\nOptions error: Unrecognized option or missing or extra parameter(s) in " +
				unknown["config"].(string) + ":5: no-such-option (version)\nUse --help for more information."},
			{chainOf(http, hop), 1, "the OpenVPN configuration uses UDP, which the previous hops do not support. If the server also supports " +
				"TCP, set the option \"proto tcp\""},
		} {
			got := c.pallium(t, "run", newProfile(t, test.network.String()))
			got.stderr = version.ReplaceAllString(got.stderr, "(version)")
			got.expect(t, 1, "", fmt.Sprintf("Error: cannot set up hop %d (openvpn): %s\n", test.hop, test.want))
		}
		check.nothingRemains()
	})
	t.Run("cleanup", func(t *testing.T) {
		check := c.newSessionCheck(t)
		s := c.start(t, chainOf(hop).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()
		check.nothingRemains()
	})
	t.Run("end", func(t *testing.T) { c.testEnd(t, hop) })
	t.Run("exit_notification", func(t *testing.T) {
		// The server otherwise believes for two minutes that the client is still connected.
		notifications := func() int {
			directory := t.TempDir()
			if err := c.lab.SaveLogs(directory); err != nil {
				t.Fatal(err)
			}
			return strings.Count(readFile(t, directory+"/openvpn-udp.log"), "client-instance exiting")
		}
		before := notifications()
		s := c.start(t, chainOf(c.changedOpenVPNHop(t, server.UDP, "nobind", "nobind\nexplicit-exit-notify 2")).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		start := time.Now()
		s.end()
		if elapsed := time.Since(start); elapsed < time.Second { // openvpn only knows full seconds.
			t.Errorf("openvpn could not have repeated its message, because the session has ended after %v", elapsed)
		}
		eventually(t, func() error {
			if notifications() == before {
				return errors.New("the server does not know that the client has ended")
			}
			return nil
		})
	})
}

// testOpenVPNReconnection interrupts the connection during a session.
func (c palliumClient) testOpenVPNReconnection(t *testing.T) {
	server := c.lab.OpenVPN
	c.logLevel = "WARNING"
	const remote, sameInterface = "remote 198.51.100.40 1194", "nobind\npersist-tun\npersist-key"
	// interruptHop makes openvpn connect again.
	interruptHop := func(t *testing.T, s clientSession, hop int) {
		t.Helper()
		kill(t, s.program(t, hop, "openvpn"), syscall.SIGUSR1)
		s.waitForText(fmt.Sprintf(`The connection of openvpn is interrupted. openvpn tries to restore it. hop=%d reason="SIGUSR1"`, hop))
	}
	interrupt := func(t *testing.T, s clientSession) {
		t.Helper()
		interruptHop(t, s, 0)
	}
	expectConnection := func(t *testing.T, s clientSession) {
		t.Helper()
		eventually(t, func() error {
			_, err := s.last(t).seenAs(public4, connectTimeout)
			return err
		})
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.last(t).expectSeenAs(t, public6, server.IPv6)
	}
	for name, hop := range map[string]object{
		"new interface":  c.changedOpenVPNHop(t, server.UDP),
		"same interface": c.changedOpenVPNHop(t, server.UDP, "nobind", sameInterface),
		// openvpn looks up the name again, although all routes lead into the tunnel that does not work any more.
		"server name": c.changedOpenVPNHop(t, server.UDP, "nobind", sameInterface, remote, "remote openvpn.test 1194"),
	} {
		t.Run(name, func(t *testing.T) {
			capture := c.lab.Capture(t)
			s := c.start(t, chainOf(hop.with("quiet", false)).String())
			s.last(t).expectSeenAs(t, public4, server.IPv4)
			process := s.program(t, 0, "openvpn")
			interrupt(t, s)
			expectConnection(t, s)
			if now := s.program(t, 0, "openvpn"); now != process {
				t.Errorf("another process is running: %d instead of %d", now, process)
			}
			s.end()
			if name != "server name" { // The first server learns this name.
				capture.CheckLeaks(t, server.IPv4)
			}
		})
	}
	t.Run("another server", func(t *testing.T) {
		// There is no route to the second server except for that through the tunnel.
		s := c.start(t, chainOf(c.changedOpenVPNHop(t, server.UDP, remote, remote+"\nremote 2001:db8:198::40 1194", "nobind",
			sameInterface+"\nserver-poll-timeout 4\nhand-window 4\nconnect-retry 1").with("quiet", false)).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		c.shell(t, "ip route add blackhole 198.51.100.40")
		defer c.shell(t, "ip route delete blackhole 198.51.100.40")
		interrupt(t, s)
		expectConnection(t, s)
	})

	// Here, openvpn has to look up the name of its server with DNS servers for which the configuration of the hop before is responsible.
	named := c.changedOpenVPNHop(t, server.TCP, "nobind", sameInterface, "remote 198.51.100.40 1194", "remote openvpn.test 1194").with("quiet", false)
	t.Run("behind a proxy", func(t *testing.T) {
		// The proxy does not support UDP, so the queries have to use TCP.
		http := httpHop(c.lab, c.lab.HTTPProxy.IPv4).with("dns", []string{public4})
		s := c.start(t, chainOf(http, named).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		interruptHop(t, s, 1)
		expectConnection(t, s)
	})

	// The server can change its mind until the next connection.
	changeOptions := func(t *testing.T, tunnel services.OpenVPNTunnel, options string) {
		t.Helper()
		writeFile(t, tunnel.ClientOptions, options)
		t.Cleanup(func() {
			if err := os.Remove(tunnel.ClientOptions); err != nil {
				t.Error(err)
			}
		})
	}
	for name, options := range map[string]string{"new interface": "nobind", "same interface": sameInterface} {
		t.Run("other DNS server, "+name, func(t *testing.T) {
			dummy := object{"type": "dummy"}
			s := c.start(t, chainOf(c.changedOpenVPNHop(t, server.UDP, "nobind", options).with("quiet", false), dummy, dummy).String())
			changeOptions(t, server.UDP, "push-remove \"dhcp-option DNS\"\npush \"dhcp-option DNS "+public4+"\"\n")
			interrupt(t, s)
			eventually(t, func() error {
				for _, namespace := range []int{1, 2} {
					if got := s.exec(t, namespace, "cat /etc/resolv.conf"); got != "nameserver "+public4 {
						return fmt.Errorf("resolv.conf in the namespace %d contains %q", namespace, got)
					}
				}
				return nil
			})
			expectConnection(t, s)
			if got := s.exec(t, 0, "cat /etc/resolv.conf"); got == "nameserver "+public4 {
				t.Error("openvpn would use the server in the tunnel")
			}
			c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "http://"+services.WebIPv4Name).expect(t, 0, server.IPv4.String(), "")
		})
	}
	t.Run("other DNS server of the previous hop", func(t *testing.T) {
		s := c.start(t, chainOf(openVPNHop(server.UDP).with("quiet", false), named).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		changeOptions(t, server.UDP, "push-remove \"dhcp-option DNS\"\npush \"dhcp-option DNS "+public4+"\"\n")
		interrupt(t, s)
		eventually(t, func() error {
			if got := s.exec(t, 1, "cat /etc/resolv.conf"); got != "nameserver "+public4 {
				return fmt.Errorf("resolv.conf contains %q", got)
			}
			return nil
		})
		expectConnection(t, s) // The second hop may have lost its connection as well, because the first one has got another address.
		interruptHop(t, s, 1)
		expectConnection(t, s)
	})
	t.Run("rejected credentials", func(t *testing.T) {
		// The option makes openvpn ask pallium for others without an end.
		s := c.start(t, chainOf(c.changedOpenVPNHop(t, server.UserPass, "nobind", "nobind\nauth-retry interact\nconnect-retry 1").with(
			"username", server.Username).with("password", server.Password)).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		changeOptions(t, server.UserPass, "disable\n")
		kill(t, s.program(t, 0, "openvpn"), syscall.SIGUSR1)
		s.waitForText(`The hop does not work any more, so its traffic is blocked. hop=0 reason="the server has rejected the username or the password`)
		s.last(t).expectRejected(t, public4)
	})
}

// testOpenVPNQuestions enters the credentials for the server in the terminal in which pallium runs.
func (c palliumClient) testOpenVPNQuestions(t *testing.T) {
	server := c.lab.OpenVPN
	hop := openVPNHop(server.UserPass).with("timeout", 6)
	const command = `read -r line; echo "The program has got: $line"; read -r line`
	profile := filepath.Join(sharedDir(t), "profile.json")
	start := func(t *testing.T, hop object) (*terminalUser, *frontEnd) {
		t.Helper()
		writeFile(t, profile, object{"network": chainOf(hop), "run": object{"command": command}}.String())
		u := newTerminalUser(t, terminal.Size{Rows: 25, Columns: 200})
		return u, startProcess(t, c.command("run", profile), u.use)
	}
	t.Run("answers", func(t *testing.T) {
		check := c.newSessionCheck(t)
		u, p := start(t, hop.with("quiet", false))
		// The user sees the messages before the question.
		u.expect("OpenVPN 2.")
		u.expect("library versions:")
		u.expect("OpenVPN username for user-pass.ovpn: ")
		u.enter("\r")
		u.expect("OpenVPN username for user-pass.ovpn: ")
		u.enter(server.Username + "\r")
		u.expect(server.Username + "\r\n")
		u.expect("OpenVPN password for user-pass.ovpn: ")
		if u.mode().Lflag&unix.ECHO != 0 {
			t.Error("the terminal would show the password")
		}
		select {
		case <-p.ended:
			t.Fatal("the session has not waited for the answer")
		case <-time.After(8 * time.Second): // The time that the user needs does not count.
		}
		u.enter(server.Password + "\r")
		u.expect("Initialization Sequence Completed")
		u.enter("text\r")
		u.expect("The program has got: text")
		expectSecret(t, server.Password, c.sessions(t))
		c.pallium(t, "exec", profile, "curl", "-sS", "--max-time", "60", "http://"+public4).expect(t, 0, server.IPv4.String(), "")
		u.enter("\r")
		if status := p.wait(); status != 0 {
			t.Errorf("got the status %d", status)
		}
		if seen := u.seen.String(); strings.Contains(seen, server.Password) {
			t.Errorf("the terminal has shown the password: %q", seen)
		}
		check.nothingRemains()
	})
	t.Run("mistake", func(t *testing.T) {
		// The option lets openvpn ask again.
		again := c.changedOpenVPNHop(t, server.UserPass, "nobind", "nobind\nauth-retry interact").with("username", server.Username)
		u, p := start(t, again)
		u.expect("OpenVPN password for client.ovpn: ")
		u.enter("wrong\r")
		u.expect("OpenVPN password for client.ovpn: ")
		u.enter(server.Password + "\r")
		u.enter("text\r")
		u.expect("The program has got: text")
		u.enter("\r")
		if status := p.wait(); status != 0 {
			t.Errorf("got the status %d", status)
		}
	})
	t.Run("interrupt", func(t *testing.T) {
		check := c.newSessionCheck(t)
		u, p := start(t, hop)
		u.expect("OpenVPN username for user-pass.ovpn: ")
		u.enter("\x03")
		if status := p.wait(); status != 128+int(unix.SIGINT) {
			t.Errorf("got the status %d", status)
		}
		check.nothingRemains()
	})
}

// testOpenVPNOptions uses a configuration file with options that do not work in a session, as many providers have them.
func (c palliumClient) testOpenVPNOptions(t *testing.T) {
	server := c.lab.OpenVPN
	t.Run("usual", func(t *testing.T) {
		// Without root privileges, there are no other users in the namespaces. The scripts would change the host.
		dns := c.shell(t, "cat /etc/resolv.conf")
		marker := filepath.Join(c.ownDir(t), "marker")
		hop := c.changedOpenVPNHop(t, server.UDP, "nobind", `nobind
daemon
management 127.0.0.1 7505 /missing
management-hold
user nobody
group nogroup
persist-key
persist-tun
up /etc/openvpn/update-resolv-conf
down "/etc/openvpn/update-systemd-resolved argument"
route-up "/usr/bin/touch `+marker+`"`)
		c.testPrivateNames(t, chainOf(hop), server.UDP.DNS, server.Addresses, server.IPv4)
		if _, err := os.Stat(marker); err != nil {
			t.Errorf("the other script has not been executed: %v", err)
		}
		if now := c.shell(t, "cat /etc/resolv.conf"); now != dns {
			t.Errorf("resolv.conf of the host contains %q, want %q", now, dns)
		}
		s := c.start(t, chainOf(hop).String())
		expectProtected(t, "PRIVATE KEY", c.sessions(t)) // openvpn sees a copy of the file.
		user := "nobody"
		if c.account != nil {
			user = c.account.Username
		}
		if owner, want := ownerOf(t, s.program(t, 0, "openvpn")), c.shell(t, "id -u "+user); fmt.Sprint(owner) != want {
			t.Errorf("openvpn belongs to the user %d, want %s", owner, want)
		}
	})
	t.Run("no scripts", func(t *testing.T) {
		hop := c.changedOpenVPNHop(t, server.UDP, "nobind", "nobind\nscript-security 1\nroute-up /usr/bin/true")
		s := c.start(t, chainOf(hop.with("quiet", false)).String())
		s.end()
		if text := s.text(); !strings.Contains(text, "External program may not be called unless '--script-security 2' or higher is enabled") {
			t.Errorf("got the messages %q", text)
		}
	})
	t.Run("own script", func(t *testing.T) {
		// It changes the DNS servers of the hop, which are then those of the next one.
		script := filepath.Join(c.ownDir(t), "script")
		writeFile(t, script, "#!/bin/sh\necho nameserver "+public6+" > /etc/resolv.conf\n")
		c.shell(t, "chmod 755 "+script)
		hop := c.changedOpenVPNHop(t, server.UDP, "nobind", "nobind\npull-filter ignore \"dhcp-option DNS\"\nup "+script)
		s := c.start(t, chainOf(hop).String())
		if got := s.exec(t, 1, "cat /etc/resolv.conf"); got != "nameserver "+public6 {
			t.Errorf("resolv.conf contains %q", got)
		}
	})
	t.Run("files", func(t *testing.T) {
		// Relative paths belong to the directory in which the user has started pallium.
		directory := c.ownDir(t)
		var parts []string
		for _, option := range []string{"ca", "cert", "key"} {
			parts = append(parts, option+" "+option+".pem")
		}
		c.run(t, `
			cd "$1"
			for name in ca cert key; do sed -n "/^<$name>/,/^<\/$name>/p" "$2" | grep -v '^<' > "$name.pem"; done
			sed '/^</,/^<\//d' "$2" > client.ovpn; echo "$3" >> client.ovpn; echo daemon >> client.ovpn
			chown --reference=. *; chmod 600 *`, directory, server.UDP.ConfigFile, strings.Join(parts, "\n"))
		profile := object{"network": chainOf(openVPNHop(server.UDP).with("config", "client.ovpn"))}
		cmd := c.command("exec", "--one-shot", profile.String(), "curl", "-sS", "--max-time", "60", "http://"+public4)
		cmd.Dir = directory
		runCommand(t, cmd, "").expect(t, 0, server.IPv4.String(), "")
	})
}
