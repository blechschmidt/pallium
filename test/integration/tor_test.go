package integration

import (
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/test/services"
)

// torPort is the port of the relays in the Tor network of the lab.
const torPort = 9001

func TestTor(t *testing.T) {
	newPalliumClient(t, services.Tor, services.SOCKS, services.HTTPProxy, services.SSH, services.OpenVPN).forEachUser(t, testTor)
}

func testTor(t *testing.T, c palliumClient) {
	exit := c.lab.Tor.Exit
	// Except for the first test, the messages of Tor would only be a nuisance.
	hop := object{"type": "tor", "quiet": true}
	var entries []netip.Addr
	for _, entry := range c.lab.Tor.Entries {
		entries = append(entries, entry.IPv4)
	}

	t.Run("exit_address", func(t *testing.T) {
		c.expectRestored(t)
		before := len(c.lab.DNS.Queries())
		capture := c.lab.Capture(t)
		s := c.start(t, chainOf(hop.with("quiet", false)).String())
		s.last(t).expectSeenAs(t, public4, exit.IPv4)
		s.last(t).expectSeenAs(t, public6, exit.IPv6)
		for url, want := range map[string]string{
			"https://check.torproject.org/api/ip": `"IsTor":true`,
			"http://" + services.WebIPv4Name:      exit.IPv4.String(),
			"http://" + services.WebIPv6Name:      exit.IPv6.String(),
		} {
			got := c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", url)
			if got.status != 0 || !strings.Contains(got.stdout, want) {
				t.Errorf("got %+v from %s, want %q", got, url, want)
			}
		}
		c.testDownload(t, s, 5<<20)
		s.end()
		// The user sees that Tor makes progress, but its messages do not disturb the program.
		if messages, output, _ := strings.Cut(s.text(), "ready\n"); !strings.Contains(messages, "Bootstrapped 100% (done): Done\n") || output != "" {
			t.Errorf("got the messages %q before the start of the program, and %q after it", messages, output)
		}
		capture.CheckLeaksToAny(t, entries...)
		c.expectQueriesFromTor(t, before)
	})
	t.Run("quiet", func(t *testing.T) {
		c.pallium(t, "exec", "--one-shot", object{"network": chainOf(hop)}.String(), "curl", "-sS", "http://"+public4).expect(
			t, 0, exit.IPv4.String(), "")
	})
	t.Run("system_configuration", func(t *testing.T) {
		// The settings in this file are for the Tor service of the system. An unknown one would make Tor end.
		c.shell(t, "cp /etc/tor/torrc /etc/tor/torrc.before; echo NoSuchOption 1 >> /etc/tor/torrc")
		defer c.shell(t, "mv /etc/tor/torrc.before /etc/tor/torrc")
		c.pallium(t, "exec", "--one-shot", object{"network": chainOf(hop)}.String(), "true").expect(t, 0, "", "")
	})
	t.Run("dns", func(t *testing.T) { c.testTorNames(t, hop) })
	t.Run("onion_service", func(t *testing.T) { c.testOnionService(t, hop) })
	t.Run("user", func(t *testing.T) { c.testTorUser(t, hop) })
	t.Run("tor_path", func(t *testing.T) { c.testTorPath(t, hop) })
	t.Run("separate_sessions", func(t *testing.T) { c.testSeparateCircuits(t, hop) })
	t.Run("chain", func(t *testing.T) {
		client, socks, http, ssh, openVPN := c.lab.Client, c.lab.SOCKS, c.lab.HTTPProxy, c.lab.SSH, c.lab.OpenVPN
		last := socksHop(c.lab, socks.IPv4).with("dns", []string{public4})
		for name, test := range map[string]struct {
			hops  []object
			exit  services.Addresses
			first []netip.Addr
			// seen contains the clients that the server of each hop must see.
			seen map[services.Service][]netip.Addr
		}{
			"after SOCKS": {
				[]object{socksHop(c.lab, socks.IPv4), hop}, exit, []netip.Addr{socks.IPv4},
				map[services.Service][]netip.Addr{services.SOCKS: {client.IPv4}, services.Tor: {socks.IPv4}},
			},
			"before SOCKS": {
				[]object{hop, last}, socks.Addresses, entries,
				map[services.Service][]netip.Addr{services.Tor: {client.IPv4}, services.SOCKS: {exit.IPv4}},
			},
			"before OpenVPN": {
				[]object{hop, openVPNHop(openVPN.TCP)}, openVPN.Addresses, entries,
				map[services.Service][]netip.Addr{services.Tor: {client.IPv4}, services.OpenVPN: {exit.IPv4}},
			},
			"all types": {
				[]object{httpHop(c.lab, http.IPv4), sshHop(c.lab, ssh.IPv4), hop, last}, socks.Addresses, []netip.Addr{http.IPv4},
				map[services.Service][]netip.Addr{
					services.HTTPProxy: {client.IPv4}, services.SSH: {http.IPv4}, services.Tor: {ssh.IPv4}, services.SOCKS: {exit.IPv4},
				},
			},
		} {
			t.Run(name, func(t *testing.T) {
				capture := c.lab.Capture(t)
				captures := make(map[services.Service]*services.Capture)
				for service := range test.seen {
					captures[service] = c.lab.CaptureServer(t, service)
				}
				s := c.start(t, chainOf(test.hops...).String())
				s.last(t).expectSeenAs(t, public4, test.exit.IPv4)
				s.last(t).expectSeenAs(t, public6, test.exit.IPv6)
				c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "http://"+services.WebIPv4Name).expect(
					t, 0, test.exit.IPv4.String(), "")
				s.end()
				capture.CheckLeaksToAny(t, test.first...)
				ports := map[services.Service]uint16{
					services.SOCKS: socks.Port, services.HTTPProxy: http.Port, services.SSH: ssh.Port, services.Tor: torPort,
					services.OpenVPN: 1194,
				}
				for service, want := range test.seen {
					if got := captures[service].Clients(t, ports[service]); !slices.Equal(got, want) {
						t.Errorf("the server for %v has got packets from %v, want %v", service, got, want)
					}
				}
			})
		}
	})
	t.Run("unreachable_network", func(t *testing.T) { c.testUnreachableTor(t, hop) })
	t.Run("failure", func(t *testing.T) {
		var servers []netip.AddrPort
		for _, entry := range entries {
			servers = append(servers, netip.AddrPortFrom(entry, torPort))
		}
		c.testFailedProgram(t, hop, "tor", 9050, exit, servers...)
	})
	t.Run("end", func(t *testing.T) {
		c.testEnd(t, hop)
		t.Run("settling", func(t *testing.T) { c.testSettling(t, hop) })
	})
}

// testSettling checks that Tor does not end immediately after the last data. The relays do not confirm that they have passed
// it on. In the fast network of the lab, a loss would be too rare for a test.
func (c palliumClient) testSettling(t *testing.T, hop object) {
	received := serveOnce(c.host.listenTCP(t, 9003), readText)
	profile := object{"network": chainOf(hop.with("dns", []string{}))}.String()
	got := c.pallium(t, "exec", profile, "bash", "-ec",
		fmt.Sprintf("echo text > /dev/tcp/%s/9003; echo $EPOCHREALTIME", c.lab.Client.IPv4))
	end := time.Now()
	expectReceived(t, received, "text\n")
	c.awaitClosing(t)
	seconds, err := strconv.ParseFloat(strings.TrimSpace(got.stdout), 64)
	if waited := end.Sub(time.UnixMicro(int64(seconds * 1e6))); err != nil || got.status != 0 || waited < 900*time.Millisecond {
		t.Errorf("got %+v, and the session has ended %v after its program", got, waited)
	}
}

// expectQueriesFromTor checks who has asked the DNS servers since there have been the given number of queries.
func (c palliumClient) expectQueriesFromTor(t *testing.T, before int) {
	t.Helper()
	for _, query := range c.lab.DNS.Queries()[before:] {
		if !slices.ContainsFunc(c.lab.Tor.Entries, func(a services.Addresses) bool { return a.Contains(query.Client.Addr().String()) }) {
			t.Errorf("unexpected query, want one from the Tor network: %v", query)
		}
	}
}

// testTorNames checks where the programs behind a Tor hop look up names.
func (c palliumClient) testTorNames(t *testing.T, hop object) {
	web := c.lab.Web.Addresses
	// The programs use the servers of the hop, of the hosts file and of the packets that they send themselves.
	const lookUp = `
		getent ahostsv4 "$1" | cut -d ' ' -f 1 | sort -u; getent ahostsv6 "$1" | cut -d ' ' -f 1 | sort -u
		dig +short "$1"; dig +short "@$2" "$1"; dig +short "@$3" "$1" AAAA; dig +short +tcp "@$2" "$1"`
	want := strings.Join([]string{
		web.IPv4.String(), web.IPv6.String(), web.IPv4.String(), web.IPv4.String(), web.IPv6.String(), web.IPv4.String(),
	}, "\n")
	t.Run("propagation", func(t *testing.T) {
		before := len(c.lab.DNS.Queries())
		s := c.start(t, chainOf(hop, object{"type": "dummy"}, object{"type": "dummy"}).String())
		var files []string
		for index := range 3 {
			files = append(files, s.exec(t, index, "cat /etc/resolv.conf"))
			if index == 0 {
				continue // Tor does not need names.
			}
			if got := s.exec(t, index, lookUp, services.WebName, public4, public6); got != want {
				t.Errorf("got the addresses %q in namespace %d, want %q", got, index, want)
			}
		}
		own, _ := s.host(t, 0).addresses(t, previousName)
		if want := []string{c.shell(t, "cat /etc/resolv.conf"), "nameserver " + own.String(), "nameserver " + own.String()}; !slices.Equal(files, want) {
			t.Errorf("the files resolv.conf contain %q, want %q", files, want)
		}
		c.expectQueriesFromTor(t, before)
	})
	t.Run("other servers", func(t *testing.T) {
		// Tor does not support UDP. Therefore, pallium asks the servers over TCP, also in place of others.
		s := c.start(t, chainOf(hop.with("dns", []string{public6})).String())
		before := len(c.lab.DNS.Queries())
		const script = `for server in "" "@$2" "@$3"; do dig +short $server "$1" AAAA; done`
		if got, want := s.exec(t, 1, script, services.ResolverName, public4, public6), strings.Repeat(public6+"\n", 3); got+"\n" != want {
			t.Errorf("got the answers %q, want %q", got, want)
		}
		c.expectQueriesFromTor(t, before)
		for _, query := range c.lab.DNS.Queries()[before:] {
			if query.Protocol != "tcp" || query.Server.String() != public6 {
				t.Errorf("unexpected query, want one over TCP to %s: %v", public6, query)
			}
		}
	})
	t.Run("builtin_dns", func(t *testing.T) {
		c.logLevel = "WARNING"
		before := len(c.lab.DNS.Queries())
		s := c.start(t, chainOf(hop.with("builtin_dns", false)).String())
		s.exec(t, 1, `
			if timeout 20 getent hosts "$1"; then exit 1; fi
			if dig +short +time=2 +tries=1 "@$2" "$1"; then exit 1; fi`, services.WebName, public4)
		s.last(t).expectSeenAs(t, public4, c.lab.Tor.Exit.IPv4)
		if queries := c.lab.DNS.Queries()[before:]; len(queries) > 0 {
			t.Errorf("unexpected queries: %v", queries)
		}
		if text := s.text(); !strings.Contains(text, "Programs are unable to look up names") {
			t.Errorf("the warning is missing: %q", text)
		}
	})
}

// testOnionService checks that the programs reach a service that only exists in the Tor network.
func (c palliumClient) testOnionService(t *testing.T, hop object) {
	onion := c.lab.Tor.Onion
	s := c.start(t, chainOf(hop).String())
	networks := map[string]netip.Prefix{"ahostsv4": netip.MustParsePrefix("10.123.0.0/16"), "ahostsv6": netip.MustParsePrefix("fd00::/8")}
	for database, network := range networks {
		out := s.exec(t, 1, `getent "$1" "$2" | cut -d ' ' -f 1 | sort -u`, database, onion)
		address, err := netip.ParseAddr(out)
		if err != nil || !network.Contains(address) {
			t.Errorf("the service has the addresses %q, want one in %v", out, network)
			continue
		}
		s.last(t).expectSeenAs(t, address.String(), netip.MustParseAddr("127.0.0.1"))
	}
	c.pallium(t, "exec", s.profile, "wget", "-q", "-O", "-", "http://"+onion).expect(t, 0, "127.0.0.1", "")
	s.end()

	s = c.start(t, chainOf(hop.with("onion_support", false)).String())
	s.exec(t, 1, `getent hosts "$1" > /dev/null; if timeout 20 getent hosts "$2"; then exit 1; fi`, services.WebName, onion)
}

// testTorUser checks who runs Tor, and that nobody else has access to its files.
func (c palliumClient) testTorUser(t *testing.T, hop object) {
	expect := func(t *testing.T, hop object, account *user.User, groups []string) {
		t.Helper()
		s := c.start(t, chainOf(hop).String())
		c.expectIdentity(t, s.program(t, 0, "tor"), account, groups)
		owner := account.Uid
		if c.account != nil {
			owner = "0" // In their own user namespace, the user is root.
		}
		if got, want := s.exec(t, 0, "stat -c '%u %a' /etc/pallium-data; ls /etc/pallium-data | grep -c '^state$'"), owner+" 700\n1"; got != want {
			t.Errorf("the directory has the owner, the mode and the number of files %q, want %q", got, want)
		}
		if out := c.shell(t, "ls -d /etc/pallium-data 2> /dev/null || true"); out != "" {
			t.Error("the directory also exists outside of the session")
		}
	}
	if c.account != nil {
		expect(t, hop.with("user", "root"), c.account, nil) // The property has no effect without root privileges.
		return
	}
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	expect(t, hop, nobody, nil)
	account := testerAccount(t)
	groups, err := account.GroupIds()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, hop.with("user", account.Username), account, groups)
	c.pallium(t, "exec", "--one-shot", object{"network": chainOf(hop.with("user", "missing"))}.String(), "true").expect(t, 1, "",
		"Error: cannot set up hop 0 (tor): cannot find the user \"missing\": user: unknown user missing\n")
}

// testTorPath replaces the program tor. The other ones only explain who they are.
func (c palliumClient) testTorPath(t *testing.T, hop object) {
	expect := func(t *testing.T, hop object, want string) {
		t.Helper()
		c.pallium(t, "exec", "--one-shot", object{"network": chainOf(hop)}.String(), "true").expect(t, 1, "",
			"Error: cannot set up hop 0 (tor): "+want+"\n")
	}
	c.setPrograms(t, map[string]string{"tor": `echo "global $1" >&2; exit 3`})
	expect(t, hop, "tor has ended: exit status 3\nglobal --ignore-missing-torrc")
	path := filepath.Join(sharedDir(t), "own-tor")
	writeFile(t, path, "#!/bin/sh\necho \"own $1, directory $(stat -c %a /etc/pallium-data)\"; exit 4\n")
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	expect(t, hop.with("tor_path", path), "tor has ended: exit status 4\nown --ignore-missing-torrc, directory 700")
	missing := path + "-missing"
	expect(t, hop.with("tor_path", missing), fmt.Sprintf(
		"the program %q is needed, but it is not installed: stat %[1]s: no such file or directory", missing))
	if c.account == nil {
		directory := filepath.Join(t.TempDir(), "private")
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		c.shell(t, "cp "+path+" "+directory)
		private := filepath.Join(directory, "own-tor")
		expect(t, hop.with("tor_path", private), "cannot start "+private+": permission denied. The user nobody needs access to this program")
		expect(t, hop.with("tor_path", private).with("user", "root"), "tor has ended: exit status 4\nown --ignore-missing-torrc, directory 700")
		// Other users do not get the secrets of root.
		t.Setenv("SECRET", "secret")
		writeFile(t, path, "#!/bin/sh\necho \"$SECRET, $HOME, $USER\"; exit 4\n")
		expect(t, hop.with("tor_path", path), "tor has ended: exit status 4\n, /nonexistent, nobody")
		expect(t, hop.with("tor_path", path).with("user", "tester"), "tor has ended: exit status 4\n, /home/tester, tester")
	}
}

// testSeparateCircuits checks that all connections of a session use the same circuit, and that another session at the same
// time has a different one.
func (c palliumClient) testSeparateCircuits(t *testing.T, hop object) {
	hop = hop.with("tor_args", []string{"--ControlPort", "9051"})
	servers := [][]string{{public4, c.lab.Web.IPv4.String()}, {public6, c.lab.Web.IPv6.String()}}
	var sessions []clientSession
	for _, addresses := range servers {
		s := c.start(t, chainOf(hop).String())
		s.exec(t, 1, `bash -c 'exec 3<>"/dev/tcp/$1/80" 4<>"/dev/tcp/$2/80"; exec sleep 1120' bash "$@" > /dev/null 2>&1 &`, addresses...)
		sessions = append(sessions, s)
	}
	for i, s := range sessions {
		eventually(t, func() error {
			out := s.exec(t, 0, `printf 'AUTHENTICATE\r\nGETINFO stream-status\r\nQUIT\r\n' | nc -w 10 127.0.0.1 9051 | tr -d '\r'`)
			circuits := make(map[string][]string) // the servers for each circuit
			for line := range strings.Lines(out) {
				// The format is "<number> <status> <circuit> <server>:<port>".
				if fields := strings.Fields(line); len(fields) == 4 && fields[1] == "SUCCEEDED" {
					circuits[fields[2]] = append(circuits[fields[2]], strings.Trim(strings.TrimSuffix(fields[3], ":80"), "[]"))
				}
			}
			for _, addresses := range circuits {
				if slices.Sort(addresses); len(circuits) == 1 && slices.Equal(addresses, slices.Sorted(slices.Values(servers[i]))) {
					return nil
				}
			}
			return fmt.Errorf("the circuits of session %d are connected with %v, want one with %v:\n%s", i, circuits, servers[i], out)
		})
	}
	sessions[0].end()
	sessions[1].last(t).expectSeenAs(t, public4, c.lab.Tor.Exit.IPv4)
}

// testUnreachableTor checks what happens if Tor cannot connect to its network.
func (c palliumClient) testUnreachableTor(t *testing.T, hop object) {
	hop = hop.with("tor_args", []string{"--Socks5Proxy", "127.0.0.1:1"}) // Nobody accepts the connections.
	t.Run("timeout", func(t *testing.T) {
		check := c.newSessionCheck(t)
		begin := time.Now()
		network := chainOf(hop.with("timeout", 5).with("circuit_build_timeout", 2))
		got := c.pallium(t, "exec", "--one-shot", object{"network": network}.String(), "true")
		duration := time.Since(begin)
		const want = "Error: cannot set up hop 0 (tor): Tor has not connected to its network within 5s\n"
		if got.status != 1 || !strings.HasPrefix(got.stderr, want) || duration < 5*time.Second || duration > 20*time.Second {
			t.Errorf("got %+v after %v, want an error that begins with %q", got, duration, want)
		}
		// Tor has started again two times.
		if resets := strings.Count(got.stderr, "Received reload signal (hup)."); resets != 2 {
			t.Errorf("got %d resets, want 2:\n%s", resets, got.stderr)
		}
		check.nothingRemains()
	})
	t.Run("interrupt", func(t *testing.T) {
		check := c.newSessionCheck(t)
		p := startProcess(t, c.command("run", newProfile(t, chainOf(hop.with("quiet", false)).String())), nil)
		p.waitForText("Bootstrapped 0% (starting)")
		p.signal(unix.SIGINT)
		if status := p.wait(); status != 128+int(unix.SIGINT) || strings.Contains(p.text(), "Error") {
			t.Errorf("got the status %d and the messages %q", status, p.text())
		}
		check.nothingRemains()
	})
	t.Run("wrong argument", func(t *testing.T) {
		network := chainOf(hop.with("tor_args", []string{"--NoSuchOption", "1"}))
		got := c.pallium(t, "exec", "--one-shot", object{"network": network}.String(), "true")
		if got.status != 1 || !strings.HasPrefix(got.stderr, "Error: cannot set up hop 0 (tor): tor has ended: exit status 1\n") ||
			!strings.Contains(got.stderr, "Unknown option 'NoSuchOption'.  Failing.") {
			t.Errorf("got %+v", got)
		}
	})
}
