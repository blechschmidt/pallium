package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/test/services"
)

// object is a part of a profile.
type object map[string]any

// String returns the object as JSON.
func (o object) String() string {
	content, err := json.Marshal(o)
	if err != nil {
		panic(err)
	}
	return string(content)
}

// with returns a copy with another value of a property.
func (o object) with(name string, value any) object {
	result := object{name: value}
	for key, value := range o {
		if key != name {
			result[key] = value
		}
	}
	return result
}

// chainOf returns the properties of a network with the given hops.
func chainOf(hops ...object) object { return object{"chain": hops} }

// proxyHop returns a hop that uses a proxy.
func proxyHop(kind string, address netip.Addr, port uint16, login services.Credentials) object {
	return object{
		"type": kind, "address": netip.AddrPortFrom(address, port).String(), "username": login.Username, "password": login.Password,
	}
}

func socksHop(lab *services.Lab, address netip.Addr) object {
	return proxyHop("socks", address, lab.SOCKS.Port, lab.SOCKS.Credentials)
}

func httpHop(lab *services.Lab, address netip.Addr) object {
	return proxyHop("http", address, lab.HTTPProxy.Port, lab.HTTPProxy.Credentials)
}

func TestSOCKS(t *testing.T) {
	c := newPalliumClient(t, services.SOCKS)
	old := c.lab.AddPeer(t)
	usernames := serveSOCKS4(t, old)
	c.forEachUser(t, func(t *testing.T, c palliumClient) {
		testSOCKS(t, c)
		t.Run("version_4", func(t *testing.T) { // This version does not support IPv6, UDP and passwords.
			hop := object{"type": "SOCKS", "address": old.IPv4.String(), "version": 4, "username": "jane", "dns": []string{"tcp://" + public4}}
			usernames.clear()
			capture := c.lab.Capture(t)
			s := c.start(t, chainOf(hop).String())
			s.last(t).expectSeenAs(t, public4, old.IPv4)
			s.last(t).expectUnreachable(t, "["+public6+"]:80")
			c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "http://"+services.WebName).expect(t, 0, old.IPv4.String(), "")
			c.testDownload(t, s, largeDownload)
			s.end()
			if text := s.text(); text != "ready\n" {
				t.Errorf("got the messages %q", text)
			}
			if got := slices.Compact(usernames.list()); !slices.Equal(got, []string{"jane"}) {
				t.Errorf("the proxy has got the usernames %q", got)
			}
			capture.CheckLeaks(t, old.IPv4)
		})
	})
}

func testSOCKS(t *testing.T, c palliumClient) {
	server := c.lab.SOCKS
	hop := socksHop(c.lab, server.IPv4)
	t.Run("egress", func(t *testing.T) {
		c.testEgress(t, chainOf(hop), server.Addresses, server.IPv4, largeDownload)
		// The server uses the default port.
		c.testExit(t, chainOf(hop.with("address", server.IPv6.String())), server.Addresses, server.IPv6)
	})
	t.Run("authentication", func(t *testing.T) {
		c.testAuthentication(t, hop, server.Credentials, "the proxy socks5://198.51.100.10:1080")
	})
	t.Run("udp_dns", func(t *testing.T) {
		c.testNames(t, chainOf(hop.with("dns", []string{public4, public6})), "udp", server.Addresses, server.IPv4)
	})
	t.Run("tun2socks_path", func(t *testing.T) { c.testTun2socks(t, hop, server.Credentials, "udp", server.Addresses) })
	t.Run("policy_routing", func(t *testing.T) {
		s := c.start(t, chainOf(hop).String())
		// The traffic of the next hop enters the tunnel, even if it is for the proxy itself. That of the hop does not, but the
		// hop can only reach the proxy.
		next, _ := s.last(t).addresses(t, previousName)
		s.exec(t, 0, `
			for address in "$1" "$2"; do ip route get "$address" from "$3" iif next | grep -q ' dev tun0 '; done
			ip route get "$1" | grep -q ' dev previous '
			if ip route get "$2" 2> /dev/null; then exit 1; fi`, server.IPv4.String(), public4, next.String())
		s.host(t, 0).expectUnreachable(t, public4+":80")
		conn, err := s.host(t, 0).connect(netip.AddrPortFrom(server.IPv4, server.Port), connectTimeout)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	})
	t.Run("end", func(t *testing.T) { c.testEnd(t, hop) })
	t.Run("end_tun2socks", func(t *testing.T) { c.testEnd(t, hop.with("tun2socks_path", "tun2socks")) })
	t.Run("quiet", func(t *testing.T) {
		wrong := hop.with("password", "wrong")
		for name, test := range map[string]struct {
			hop    object
			quiet  bool // the property of the profile
			option string
			want   bool // that there is a message
		}{
			"default":          {hop: wrong, want: true},
			"hop":              {hop: wrong.with("quiet", true)},
			"profile":          {hop: wrong, quiet: true},
			"option":           {hop: wrong, option: "--quiet"},
			"hop, not profile": {hop: wrong.with("quiet", false), quiet: true, want: true},
		} {
			c.logLevel = "WARNING"
			profile := object{"network": chainOf(test.hop.with("dns", []string{})), "run": object{"quiet": test.quiet}}
			args := []string{"exec", "--one-shot", profile.String(), "curl", "-s", "http://" + public4}
			if test.option != "" {
				args = slices.Insert(args, 1, test.option)
			}
			got := c.pallium(t, args...)
			if got.status != cannotConnect || (got.stderr != "") != test.want {
				t.Errorf("%s: got %+v", name, got)
			}
		}
	})
	t.Run("closed_output", func(t *testing.T) {
		// The program that has started pallium does not read its messages any more. This must not end any process.
		check := c.newSessionCheck(t)
		c.logLevel = "WARNING"
		s := clientSession{c, newProfile(t, chainOf(hop.with("password", "wrong").with("dns", []string{})).String()), nil}
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		s.frontEnd = startProcess(t, c.command("run", s.profile), func(cmd *exec.Cmd) { cmd.Stderr = writer })
		t.Cleanup(s.end)
		s.waitForText("ready\n")
		relay := s.relay(t, 0)
		reader.Close()
		writer.Close()
		for range 2 {
			if got := c.pallium(t, "exec", s.profile, "curl", "-s", "http://"+public4); got.status != cannotConnect {
				t.Errorf("got %+v, want an error", got)
			}
		}
		if now := s.relay(t, 0); now != relay {
			t.Errorf("the process of the tunnel is now %d instead of %d", now, relay)
		}
		kill(t, relay, syscall.SIGKILL) // The next message is from the supervisor.
		eventually(t, func() error {
			if out := s.exec(t, 0, "ip link show tun0 2>&1 || true"); !strings.Contains(out, "does not exist") {
				return fmt.Errorf("the interface still exists: %s", out)
			}
			return nil
		})
		s.exec(t, 1, "sleep 1")
		c.pallium(t, "exec", s.profile, "echo", "still running").expect(t, 0, "still running\n", "")
		s.end()
		check.nothingRemains()
	})
	t.Run("loopback_address", func(t *testing.T) {
		// The user means a proxy on the same computer, but the session cannot reach it.
		c.logLevel = "WARNING"
		for _, quiet := range []bool{false, true} {
			network := chainOf(object{"type": "socks", "address": "127.0.0.1", "quiet": quiet, "dns": []string{}})
			got := c.pallium(t, "exec", "--one-shot", object{"network": network}.String(), "curl", "-s", "http://"+public4)
			if got.status != cannotConnect || strings.Contains(got.stderr, "The proxy has a loopback address.") == quiet {
				t.Errorf("got %+v, want a warning: %v", got, !quiet)
			}
		}
	})
}

func TestHTTPProxy(t *testing.T) {
	newPalliumClient(t, services.HTTPProxy).forEachUser(t, testHTTPProxy)
}

func testHTTPProxy(t *testing.T, c palliumClient) {
	server := c.lab.HTTPProxy
	hop := httpHop(c.lab, server.IPv4)
	t.Run("egress", func(t *testing.T) {
		c.testEgress(t, chainOf(hop), server.Addresses, server.IPv4, largeDownload)
		// The server uses the default port.
		c.testExit(t, chainOf(hop.with("address", server.IPv6.String())), server.Addresses, server.IPv6)
	})
	t.Run("authentication", func(t *testing.T) {
		c.testAuthentication(t, hop, server.Credentials, "the proxy http://198.51.100.20:3128")
	})
	t.Run("tcp_dns", func(t *testing.T) { // An HTTP proxy does not support UDP.
		c.testNames(t, chainOf(hop.with("dns", []string{public4, public6})), "tcp", server.Addresses, server.IPv4)
	})
	t.Run("tun2socks_path", func(t *testing.T) { c.testTun2socks(t, hop, server.Credentials, "tcp", server.Addresses) })
	t.Run("end", func(t *testing.T) { c.testEnd(t, hop) })
}

// serveSOCKS4 runs a proxy on the default port of a computer that only knows version 4 of SOCKS. The result contains the username of
// each request.
func serveSOCKS4(t *testing.T, m *services.Machine) *arrivals {
	t.Helper()
	var listener net.Listener
	if err := m.Do(func() (err error) {
		listener, err = net.Listen("tcp4", ":1080")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	usernames := new(arrivals)
	serve := func(conn net.Conn) error {
		defer conn.Close()
		reader := bufio.NewReader(conn)
		var request struct {
			Version, Command uint8
			Port             uint16
			Address          [4]byte
		}
		if err := binary.Read(reader, binary.BigEndian, &request); err != nil {
			return err
		}
		username, err := reader.ReadString(0)
		if err != nil || request.Version != 4 || request.Command != 1 {
			return fmt.Errorf("invalid request %+v: %w", request, err)
		}
		usernames.add(strings.TrimSuffix(username, "\x00"))
		var server net.Conn
		if err := m.Do(func() (err error) {
			address := netip.AddrPortFrom(netip.AddrFrom4(request.Address), request.Port)
			server, err = net.DialTimeout("tcp", address.String(), connectTimeout)
			return err
		}); err != nil {
			conn.Write([]byte{1: 0x5b, 7: 0}) // The request has failed.
			return nil
		}
		defer server.Close()
		conn.Write([]byte{1: 0x5a, 7: 0})
		go func() {
			io.Copy(server, reader)
			server.(*net.TCPConn).CloseWrite()
		}()
		io.Copy(conn, server)
		return nil
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				if err := serve(conn); err != nil {
					t.Error(err)
				}
			}()
		}
	}()
	return usernames
}

// last returns the network namespace of the programs of the user.
func (s clientSession) last(t *testing.T) host {
	t.Helper()
	return s.host(t, len(s.state(t).Chain)-1)
}

// testExit checks that web servers see the addresses of the last hop, and that the client only sends packets to the first
// one.
func (c palliumClient) testExit(t *testing.T, network object, exit services.Addresses, first netip.Addr, programs ...func(clientSession)) {
	t.Helper()
	c.expectRestored(t)
	capture := c.lab.Capture(t)
	s := c.start(t, network.String())
	s.last(t).expectSeenAs(t, public4, exit.IPv4)
	s.last(t).expectSeenAs(t, public6, exit.IPv6)
	for _, run := range programs {
		run(s)
	}
	s.end()
	if text := s.text(); text != "ready\n" {
		t.Errorf("got the messages %q", text)
	}
	capture.CheckLeaks(t, first)
}

// largeDownload is a number of bytes that do not fit into the buffers between a web server and a program.
const largeDownload = 20 << 20

// testEgress does the same as testExit, and also runs programs that exchange more data. One of them downloads the given
// number of bytes.
func (c palliumClient) testEgress(t *testing.T, network object, exit services.Addresses, first netip.Addr, size int) {
	t.Helper()
	c.testExit(t, network, exit, first, func(s clientSession) {
		t.Helper()
		for url, want := range map[string]netip.Addr{"https://" + public4: exit.IPv4, "https://[" + public6 + "]": exit.IPv6} {
			c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", url).expect(t, 0, want.String(), "")
		}
		c.testDownload(t, s, size)
	})
}

// testDownload checks that a program of a session receives the given number of bytes from a web server.
func (c palliumClient) testDownload(t *testing.T, s clientSession, size int) {
	t.Helper()
	url := fmt.Sprintf("http://%s/download/%d", public4, size)
	c.pallium(t, "exec", s.profile, "sh", "-c", "curl -sS --max-time 60 "+url+" | wc -c").expect(t, 0, fmt.Sprintln(size), "")
}

// testNames checks that the programs of a session look up names through the last hop, and that they can use the results.
// Its DNS servers must be those on the internet.
func (c palliumClient) testNames(t *testing.T, network object, protocol string, exit services.Addresses, first netip.Addr) {
	t.Helper()
	c.testLookups(t, network, exit, first, func(query services.Query) bool {
		return query.Protocol == protocol && exit.Contains(query.Client.Addr().String()) && c.lab.DNS.Public.Contains(query.Server.String())
	})
}

// testPrivateNames does the same with DNS servers that can only be reached through the last hop. They must be those of
// this hop.
func (c palliumClient) testPrivateNames(t *testing.T, network object, servers, exit services.Addresses, first netip.Addr) {
	t.Helper()
	c.testLookups(t, network, exit, first, func(query services.Query) bool {
		return query.Protocol == "udp" && servers.Contains(query.Server.String())
	}, func(s clientSession) {
		t.Helper()
		var want []string
		for _, server := range servers.All() {
			want = append(want, "nameserver "+server.String())
		}
		if got := s.exec(t, -1, "cat /etc/resolv.conf"); got != strings.Join(want, "\n") {
			t.Errorf("resolv.conf contains %q, want %q", got, want)
		}
	})
}

// testLookups checks that the programs of a session can use names, and that all queries are as expected.
func (c palliumClient) testLookups(
	t *testing.T, network object, exit services.Addresses, first netip.Addr, isExpected func(services.Query) bool,
	programs ...func(clientSession),
) {
	t.Helper()
	before := len(c.lab.DNS.Queries())
	c.testExit(t, network, exit, first, append(programs, func(s clientSession) {
		t.Helper()
		for name, want := range map[string]netip.Addr{services.WebIPv4Name: exit.IPv4, services.WebIPv6Name: exit.IPv6} {
			c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "http://"+name).expect(t, 0, want.String(), "")
		}
	})...)
	queries := c.lab.DNS.Queries()[before:]
	for _, query := range queries {
		if !isExpected(query) {
			t.Errorf("unexpected query: %v", query)
		}
	}
	if len(queries) == 0 {
		t.Error("the DNS servers have not got any query")
	}
}

// testAuthentication checks that a hop needs the right username and password, and that nobody else can read them.
func (c palliumClient) testAuthentication(t *testing.T, hop object, login services.Credentials, proxy string) {
	t.Helper()
	c.logLevel = "WARNING"
	for name, hop := range map[string]object{
		"wrong password": hop.with("password", "wrong"),
		"no username":    {"type": hop["type"], "address": hop["address"]},
	} {
		s := c.start(t, chainOf(hop.with("dns", []string{})).String())
		for range 2 {
			for _, server := range []string{public4, public6} {
				url := "http://" + netip.AddrPortFrom(netip.MustParseAddr(server), 80).String()
				if got := c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", url); got.status != cannotConnect {
					t.Errorf("%s: got %+v from %s, want an error", name, got, server)
				}
			}
		}
		s.end()
		// There is only one message until the proxy works.
		if text := s.text(); strings.Count(text, proxy) != 1 || strings.Contains(text, "wrong") {
			t.Errorf("%s: got the messages %q, want one that contains %q and no password", name, text, proxy)
		}
	}

	// The secrets are neither in log messages nor in a place that other users can read.
	c.logLevel = "DEBUG"
	s := c.start(t, chainOf(hop.with("dns", []string{public4})).String())
	if got := c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "http://"+public4); got.status != 0 {
		t.Errorf("got %+v with the right credentials", got)
	}
	expectSecret(t, login.Password, c.sessions(t))
	if c.account == nil {
		c.expectUnprivileged(t, s.relay(t, 0)) // It knows the password.
	}
	s.end()
	if text := s.text(); !strings.Contains(text, "the session is ready") || strings.Contains(text, login.Password) {
		t.Errorf("got the messages %s, want those with details, but not the password", text)
	}
}

// testTun2socks uses the program tun2socks in place of the client for proxies that is a part of pallium.
func (c palliumClient) testTun2socks(t *testing.T, hop object, login services.Credentials, protocol string, exit services.Addresses) {
	t.Helper()
	path, err := exec.LookPath("tun2socks")
	if err != nil {
		t.Fatal(err)
	}
	if c.account == nil {
		// The program can be in a directory that only root can use, although it runs as another user.
		private := filepath.Join(t.TempDir(), "private")
		if err := os.Mkdir(private, 0o700); err != nil {
			t.Fatal(err)
		}
		c.shell(t, "cp "+path+" "+private)
		path = filepath.Join(private, filepath.Base(path))
	}
	network := chainOf(hop.with("tun2socks_path", path).with("dns", []string{public4, public6}))
	first := netip.MustParseAddrPort(hop["address"].(string)).Addr()
	c.testNames(t, network, protocol, exit, first)

	capture := c.lab.Capture(t)
	c.logLevel = "DEBUG" // The program itself would write the password to its log then.
	s := c.start(t, network.String())
	s.last(t).expectSeenAs(t, public4, exit.IPv4)
	relay := s.relay(t, 0)
	directory := fmt.Sprintf("/proc/%d", relay)
	arguments, err := os.ReadFile(directory + "/cmdline")
	if err != nil || !strings.HasPrefix(string(arguments), path+"\x00") {
		t.Errorf("the arguments of the program are %q (%v)", arguments, err)
	}
	c.expectOwnUser(t, relay)
	if c.account == nil { // Nobody else can use the interface.
		owner := fmt.Sprintf(" persist on user %d ", ownerOf(t, relay))
		if out := s.exec(t, 0, "ip -details link show tun0"); !strings.Contains(out, owner) {
			t.Errorf("got the interface %q, want%s", out, owner)
		}
	}
	expectSecret(t, login.Password, c.sessions(t))
	kill(t, relay, syscall.SIGKILL)
	s.waitForText("The hop does not work any more, so its traffic is blocked. hop=0 reason=\"tun2socks has ended: signal: killed\"")
	eventually(t, func() error {
		if out := s.exec(t, 0, "ip link show tun0 2>&1 || true"); !strings.Contains(out, "does not exist") {
			return fmt.Errorf("the interface still exists: %s", out)
		}
		return nil
	})
	s.last(t).expectUnreachable(t, public4+":80")
	s.end()
	capture.CheckLeaks(t, first)
	if text := s.text(); strings.Contains(text, login.Password) {
		t.Errorf("the messages contain the password: %s", text)
	}

	// The global configuration can also contain the path.
	c.logLevel = ""
	c.setPrograms(t, map[string]string{"tun2socks": `exec env REPLACED=yes tun2socks "$@"`})
	s = c.start(t, chainOf(hop).String())
	s.last(t).expectSeenAs(t, public4, exit.IPv4)
	variables, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", s.relay(t, 0)))
	if err != nil || !strings.Contains(string(variables), "REPLACED=yes\x00") {
		t.Errorf("the session does not use the program from the global configuration (%v)", err)
	}
	s.end()

	// The error contains the reason, but no password, even if the program shows its configuration.
	program := filepath.Join(sharedDir(t), "tun2socks")
	writeFile(t, program, "#!/bin/sh\necho the reason >&2; grep proxy \"$2\" >&2; exit 3\n")
	c.shell(t, "chmod 755 "+program)
	profile := object{"network": chainOf(hop.with("tun2socks_path", program).with("quiet", true))}
	scheme := map[any]string{"socks": "socks5", "http": "http"}[hop["type"]]
	c.pallium(t, "exec", "--one-shot", profile.String(), "true").expect(t, 1, "", fmt.Sprintf("Error: cannot set up hop 0 (%s): "+
		"tun2socks has ended: exit status 3\nthe reason\nproxy: \"%s://%s\"\n", hop["type"], scheme, hop["address"]))
}

// ownerOf returns the ID of the user who runs a process.
func ownerOf(t *testing.T, pid int) int {
	t.Helper()
	info, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Uid)
}

// expectOwnUser checks that a process does not have root privileges. If pallium has them, it also checks that no other user can
// see the files and the environment of the process, not even nobody, who runs other programs as well.
func (c palliumClient) expectOwnUser(t *testing.T, pid int) {
	t.Helper()
	uid := ownerOf(t, pid)
	if c.account != nil {
		if tester := int(lookupTester(t).Uid); uid != tester {
			t.Errorf("the process belongs to the user %d instead of %d", uid, tester)
		}
		return
	}
	nobody := security.LeastPrivilegedUser().UID
	if uid == 0 || uid == nobody {
		t.Errorf("the process belongs to the user %d", uid)
	}
	for user, want := range map[int]bool{nobody: false, uid: true} {
		out, err := c.lab.Client.Command(t.Context(), "setpriv", "--reuid", strconv.Itoa(user), "--regid", strconv.Itoa(user), "--clear-groups",
			"sh", "-c", `cat "$1/environ" "$1/fd/3"`, "sh", fmt.Sprintf("/proc/%d", pid)).CombinedOutput()
		if got := err == nil; got != want {
			t.Errorf("the user %d can read the files of the process: %v (%s)", user, got, out)
		}
	}
}

// testEnd checks that a hop passes on what programs send immediately before the end of the session. The receiver is the
// client itself.
func (c palliumClient) testEnd(t *testing.T, hop object) {
	mode := sessionMode{client: c, properties: `"chain": [` + hop.with("dns", []string{}).String() + `]`}
	address := c.lab.Client.IPv4.String()
	for name, test := range map[string]struct {
		delay time.Duration // of the network, as on the internet
		run   func(t *testing.T)
	}{
		"last_data": {50 * time.Millisecond, func(t *testing.T) { testLastData(t, mode, c.host, address, 9000) }},
		// The program of a hop can accept data before the server has. While it waits for the answer, it does nothing.
		"late_server": {200 * time.Millisecond, func(t *testing.T) { testLateServer(t, mode, c.host, address, 9002) }},
	} {
		t.Run(name, func(t *testing.T) {
			c.lab.Capture(t) // It is only necessary if the test fails.
			c.delay(t, test.delay)
			test.run(t)
			c.awaitClosing(t)
		})
	}
}

// awaitClosing waits until the client has closed all connections at the ports of its own servers, see testEnd. If a session has
// ended before the last packet of such a connection, nobody confirms this packet. The client would repeat it for minutes, so that
// the recording of a later test could contain it.
func (c palliumClient) awaitClosing(t *testing.T) {
	t.Helper()
	const retries = "net.ipv4.tcp_orphan_retries"
	defer c.shell(t, "sysctl -qw "+retries+"="+c.shell(t, "sysctl -n "+retries))
	c.shell(t, "sysctl -qw "+retries+"=1")
	eventually(t, func() error {
		if out := c.shell(t, "ss -Htn state connected exclude time-wait sport ge 9000 and sport le 9003"); out != "" {
			return fmt.Errorf("there are still connections: %s", out)
		}
		return nil
	})
}

// delay lets everything that the client sends arrive later, until the end of the test.
func (c palliumClient) delay(t *testing.T, delay time.Duration) {
	t.Helper()
	queue := func(ctx context.Context, args ...string) {
		t.Helper()
		commandOutput(t, c.lab.Client.Command(ctx, "tc", append([]string{"qdisc"}, args...)...))
	}
	queue(t.Context(), "add", "dev", "eth0", "root", "netem", "delay", delay.String(), "limit", "100000" /* packets */)
	t.Cleanup(func() { queue(context.WithoutCancel(t.Context()), "delete", "dev", "eth0", "root") })
}

// expectProtected checks that a directory has files with a secret, and that only their owner can read them.
func expectProtected(t *testing.T, secret, directory string) {
	t.Helper()
	found := false
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return nil // Files can disappear.
		}
		content, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(content, []byte(secret)) {
			return nil
		}
		found = true
		if info, err := entry.Info(); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("the file %s contains a secret and has the mode %v (%v)", path, info.Mode(), err)
		}
		return nil
	})
	if err != nil || !found {
		t.Errorf("there is no file with the secret in %s (%v)", directory, err)
	}
}

// expectSecret checks that no process has a secret in its arguments or environment, and that no file in the directories
// contains it.
func expectSecret(t *testing.T, secret string, directories ...string) {
	t.Helper()
	var paths []string
	for _, name := range []string{"cmdline", "environ"} {
		found, err := filepath.Glob("/proc/[0-9]*/" + name)
		if err != nil || len(found) == 0 {
			t.Fatalf("there are no processes (%v)", err)
		}
		paths = append(paths, found...)
	}
	for _, directory := range directories {
		before := len(paths)
		err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.Type().IsRegular() {
				paths = append(paths, path)
			}
			return nil // Files can disappear.
		})
		if err != nil || len(paths) == before {
			t.Errorf("there are no files in %s (%v)", directory, err)
		}
	}
	for _, path := range paths {
		if content, err := os.ReadFile(path); err == nil && bytes.Contains(content, []byte(secret)) {
			t.Errorf("the file %s contains a password", path)
		}
	}
}

// TestKillSwitch checks what happens to the traffic of a session if a hop fails.
func TestKillSwitch(t *testing.T) {
	newPalliumClient(t, services.SOCKS).forEachUser(t, testFailedHop)
}

func testFailedHop(t *testing.T, c palliumClient) {
	server := c.lab.SOCKS
	network := chainOf(socksHop(c.lab, server.IPv4).with("dns", []string{public4}))
	// fail starts a session and ends the process that sends the traffic of the programs to the proxy.
	fail := func(t *testing.T, network object, message string) clientSession {
		t.Helper()
		s := c.start(t, network.String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		kill(t, s.relay(t, 0), syscall.SIGKILL)
		s.waitForText("The hop does not work any more, so its traffic " + message)
		eventually(t, func() error {
			if out := s.exec(t, 0, "ip link show tun0 2>&1 || true"); !strings.Contains(out, "does not exist") {
				return fmt.Errorf("the interface still exists: %s", out)
			}
			return nil
		})
		return s
	}
	t.Run("enabled", func(t *testing.T) {
		capture := c.lab.Capture(t)
		s := fail(t, network, "is blocked.")
		for _, address := range []string{public4 + ":80", "[" + public6 + "]:80", public4 + ":53", netip.AddrPortFrom(server.IPv4, server.Port).String()} {
			s.last(t).expectUnreachable(t, address)
		}
		s.exec(t, 1, `
			if timeout 10 getent hosts "$1"; then exit 1; fi
			ping -c 1 -W 1 "$2" > /dev/null || true; ping -c 1 -W 1 "$3" > /dev/null || true
			echo test | timeout 1 nc -u -w 1 "$2" 1234 || true`, services.WebName, public4, public6)
		// The hop itself does not have any other route either, for example for the programs that it uses.
		for _, address := range []string{public4 + ":80", "[" + public6 + "]:80"} {
			s.host(t, 0).expectUnreachable(t, address)
		}
		s.end()
		capture.CheckLeaks(t, server.IPv4)
	})
	t.Run("disabled", func(t *testing.T) {
		s := fail(t, network.with("kill_switch", false), "bypasses it.")
		s.last(t).expectSeenAs(t, public4, c.lab.Client.IPv4)
		s.last(t).expectSeenAs(t, public6, c.lab.Client.IPv6)
		s.exec(t, 1, `getent hosts "$1"`, services.WebName)
	})
}

// relay returns the process that sends the traffic from the namespaces of a hop into its tunnel.
func (s clientSession) relay(t *testing.T, hop int) int {
	t.Helper()
	state := s.state(t)
	set := state.Chain[hop].Netns
	network := networkOfProcess(t, set.PID)
	children, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", state.PID))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range children {
		content, err := os.ReadFile(path)
		if err != nil {
			continue // The thread has ended.
		}
		for _, field := range strings.Fields(string(content)) {
			pid, err := strconv.Atoi(field)
			if err != nil {
				t.Fatal(err)
			}
			if pid != set.PID && networkOfProcess(t, pid) == network {
				return pid
			}
		}
	}
	t.Fatalf("hop %d has no process for its tunnel", hop)
	return 0
}

// TestDNS checks which servers the programs of a session ask, and how.
func TestDNS(t *testing.T) {
	newPalliumClient(t, services.SOCKS, services.HTTPProxy).forEachUser(t, testDNS)
}

func testDNS(t *testing.T, c palliumClient) {
	client := c.lab.Client.Addresses
	dummy := func(servers ...string) object { return object{"type": "dummy", "dns": append([]string{}, servers...)} }
	// start starts a session. The result is a function that runs a script in the last namespace and returns its output, and
	// a list of the queries. Each item consists of the server and the protocol.
	start := func(t *testing.T, network object) (s clientSession, ask func(script string, args ...string) (string, []string)) {
		t.Helper()
		s = c.start(t, network.String())
		return s, func(script string, args ...string) (string, []string) {
			t.Helper()
			before := len(c.lab.DNS.Queries())
			out := s.exec(t, len(s.state(t).Chain)-1, script, args...)
			var asked []string
			for _, query := range c.lab.DNS.Queries()[before:] {
				if item := query.Protocol + " " + query.Server.String(); !slices.Contains(asked, item) {
					asked = append(asked, item)
				}
				if !client.Contains(query.Client.Addr().String()) {
					t.Errorf("unexpected client: %v", query)
				}
			}
			return out, asked
		}
	}
	const lookUp, lookUpText = `getent ahostsv4 "$1" | cut -d ' ' -f 1 | sort -u`, `dig +short "$1" "$2" TXT | tr -d '" \n' | wc -c`
	const large = "3334" // the length of the text without spaces
	expect := func(t *testing.T, got string, queries []string, want string, wantQueries ...string) {
		t.Helper()
		if got != want || !slices.Equal(queries, wantQueries) {
			t.Errorf("got %q with the queries %q, want %q with %q", got, queries, want, wantQueries)
		}
	}

	t.Run("udp", func(t *testing.T) {
		s, ask := start(t, chainOf(dummy(public4, public6)))
		got, queries := ask(lookUp, services.ResolverName)
		expect(t, got, queries, public4, "udp "+public4)
		if got, want := s.exec(t, 1, "cat /etc/resolv.conf"), "nameserver "+public4+"\nnameserver "+public6; got != want {
			t.Errorf("resolv.conf contains %q, want %q", got, want)
		}
	})
	t.Run("tcp", func(t *testing.T) {
		for _, address := range []string{public4, public4 + ":53", public6, "[" + public6 + "]:53"} {
			_, ask := start(t, chainOf(dummy("tcp://"+address)))
			server := public4
			if strings.Contains(address, "2606") {
				server = public6
			}
			got, queries := ask(lookUp, services.WebName)
			expect(t, got, queries, c.lab.Web.IPv4.String(), "tcp "+server)
			// The programs can use both protocols. The first answer does not fit into a datagram.
			for _, option := range []string{"+notcp", "+tcp"} {
				got, queries = ask(lookUpText, option, services.LargeName)
				expect(t, got, queries, large, "tcp "+server)
			}
		}
	})
	t.Run("mixed", func(t *testing.T) {
		_, ask := start(t, chainOf(dummy(public4, "tcp://"+public6)))
		got, queries := ask(lookUp, services.WebName)
		expect(t, got, queries, c.lab.Web.IPv4.String(), "tcp "+public6)
		_, ask = start(t, chainOf(dummy(public4, "tcp://"+public4+":1"))) // Nobody accepts the connection.
		got, queries = ask(lookUp, services.WebName)
		expect(t, got, queries, c.lab.Web.IPv4.String(), "udp "+public4)
	})
	t.Run("none", func(t *testing.T) {
		s, ask := start(t, chainOf(dummy()))
		got, queries := ask(`cat /etc/resolv.conf; if timeout 20 getent hosts "$1"; then exit 1; fi`, services.WebName)
		expect(t, got, queries, "")
		s.end()
	})
	t.Run("host_services", func(t *testing.T) {
		// The C library asks these services before the DNS servers. They would use the network of the host.
		requests := c.listenAsNSCD(t)
		if got := c.shell(t, "getent ahostsv4 "+services.WebName+" | cut -d ' ' -f 1 | sort -u"); got != c.lab.Web.IPv4.String() {
			t.Errorf("got the address %q on the host", got)
		}
		if got := requests(); !slices.Contains(got, services.WebName) {
			t.Fatalf("nscd has only got the requests %q", got)
		}
		s, _ := start(t, chainOf(dummy(public4)))
		for index := range 2 {
			got := s.exec(t, index, "ls -A /run/nscd /run/systemd/resolve; "+lookUp, services.WebName)
			if want := "/run/nscd:\n\n/run/systemd/resolve:\n" + c.lab.Web.IPv4.String(); got != want {
				t.Errorf("got %q in namespace %d, want %q", got, index, want)
			}
		}
		if got := requests(); slices.Contains(got, services.WebName) {
			t.Errorf("nscd has got the requests %q from the session", got)
		}
	})
	t.Run("late_host_services", func(t *testing.T) {
		// A service can start during the session, and then even replace its directory.
		remove := func() { c.shell(t, "rm -rf /run/nscd") }
		remove()
		defer remove()
		s, _ := start(t, chainOf(dummy(public4)))
		for range 3 {
			remove()
			c.shell(t, "mkdir /run/nscd; touch /run/nscd/socket")
			for index := range 2 {
				eventually(t, func() error {
					if got := s.exec(t, index, "ls -A /run/nscd"); got != "" {
						return fmt.Errorf("the programs in namespace %d see the files %q", index, got)
					}
					return nil
				})
			}
		}
		if text := s.text(); text != "ready\n" {
			t.Errorf("got the messages %q", text)
		}
	})
	t.Run("propagation", func(t *testing.T) {
		socks, http := socksHop(c.lab, c.lab.SOCKS.IPv4), httpHop(c.lab, c.lab.HTTPProxy.IPv4)
		for name, test := range map[string]struct {
			hops []object
			want []string // The word "own" stands for an address of the session, and the first item is the default.
		}{
			"dummy without servers": {[]object{dummy(public4), {"type": "dummy"}, {"type": "dummy"}}, []string{public4, public4}},
			"changed":               {[]object{dummy(public4), dummy(public6)}, []string{public4, public6}},
			"TCP":                   {[]object{dummy("tcp://" + public4), {"type": "dummy"}, {"type": "dummy"}}, []string{"own", "own"}},
			"proxy without servers": {[]object{dummy(public4), socks}, []string{public4, ""}},
			"SOCKS":                 {[]object{socks.with("dns", []string{public4}), {"type": "dummy"}}, []string{public4}},
			"HTTP":                  {[]object{http.with("dns", []string{public4}), {"type": "dummy"}}, []string{"own"}},
			// A hop behind one without UDP cannot use it either.
			"after HTTP": {[]object{http.with("dns", []string{public4}), dummy(public6)}, []string{"own", "own"}},
		} {
			s := c.start(t, chainOf(test.hops...).String())
			own := make(map[string]bool)
			if count := len(s.state(t).Chain); count != len(test.want)+1 {
				t.Errorf("%s: got %d sets of namespaces, want %d", name, count, len(test.want)+1)
				continue
			}
			for i, want := range test.want {
				got := s.exec(t, i+1, "sed 's/^nameserver //' /etc/resolv.conf")
				if want == "own" {
					own[got] = true
					if address, err := netip.ParseAddr(got); err != nil || !address.IsPrivate() {
						t.Errorf("%s: got the server %q in namespace %d, want one of the session", name, got, i+1)
					}
				} else if got != want {
					t.Errorf("%s: got the servers %q in namespace %d, want %q", name, got, i+1, want)
				}
			}
			if last := len(test.want); test.want[last-1] != "" {
				if got := s.exec(t, last, lookUp, services.WebName); got != c.lab.Web.IPv4.String() {
					t.Errorf("%s: got the address %q", name, got)
				}
			}
			s.end()
		}
	})
}

// listenAsNSCD plays the service nscd on the client, but has no answers. The result is a function that returns what programs
// have asked for since the last call, such as the name of a computer. Programs also ask for users and groups.
func (c palliumClient) listenAsNSCD(t *testing.T) (requests func() []string) {
	t.Helper()
	const directory, socket = "/run/nscd", "/run/nscd/socket"
	var listener *net.UnixListener
	err := c.lab.Client.Do(func() (err error) {
		// The empty directory remains on the system, but only the client has the file system.
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return err
		}
		if err := unix.Mount("tmpfs", directory, "tmpfs", 0, "mode=0755"); err != nil {
			return err
		}
		if listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: socket}); err != nil {
			return err
		}
		listener.SetUnlinkOnClose(false)
		return os.Chmod(socket, 0o666)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
		if err := c.lab.Client.Do(func() error { return unix.Unmount(directory, unix.MNT_DETACH) }); err != nil {
			t.Error(err)
		}
	})

	const marker = "marker"
	keys := make(chan string, 1000)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// A request consists of the version of the protocol, the kind of the request, the length of the key, and the key.
			var header struct{ Version, Kind, Length int32 }
			conn.SetDeadline(time.Now().Add(waitTime))
			if err := binary.Read(conn, binary.NativeEndian, &header); err == nil && header.Length > 0 && header.Length < 1000 {
				key := make([]byte, header.Length)
				if _, err := io.ReadFull(conn, key); err == nil {
					keys <- strings.TrimRight(string(key), "\x00")
				}
			}
			conn.Close()
		}
	}()
	return func() []string {
		t.Helper()
		// The connections are accepted in their order, so nothing is missing before this request.
		request, err := binary.Append(nil, binary.NativeEndian, [3]int32{2, 0, int32(len(marker))})
		if err != nil {
			t.Fatal(err)
		}
		err = c.lab.Client.Do(func() error {
			conn, err := net.Dial("unix", socket)
			if err != nil {
				return err
			}
			defer conn.Close()
			_, err = conn.Write(append(request, marker...))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		var result []string
		for key := range keys {
			if key == marker {
				break
			}
			result = append(result, key)
		}
		return result
	}
}
