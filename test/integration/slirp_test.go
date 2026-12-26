package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/test/services"
)

// slirpBackend is a network stack in user space.
type slirpBackend struct {
	name     string // the value of the property slirp_backend
	command  string // the beginning of the command line of its process
	program  string // what error messages call it
	datagram int    // the largest size of a datagram that works with both IP versions
}

var slirpBackends = []slirpBackend{
	{"embedded", "pallium internal netstack", "the user-mode network stack", 65507},
	{"slirpnetstack", "/usr/local/bin/slirpnetstack -quiet ", "slirpnetstack", 65507},
	{"slirp4netns", "/usr/bin/slirp4netns ", "slirp4netns", 65472}, // It does not support fragments of IPv6 packets.
}

const echoPort = 7

// second4 and second6 are the addresses of the client in its second network, which is not part of the lab. The computer
// at the other end has those of the echo server.
const (
	network4, network6 = "198.18.0.", "2001:db8:18::"
	second4, second6   = network4 + "2", network6 + "2"
	echo4, echo6       = network4 + "1", network6 + "1"
)

// TestSlirp connects sessions with the network of the host through a network stack in user space. Most of them belong to
// an ordinary user.
func TestSlirp(t *testing.T) {
	root := newPalliumClient(t, services.WireGuard)
	c := root.asTester(t)
	second := uplink(t, c.host, "eth1", 5000, network4, network6)
	second.serveEcho(t)

	for _, backend := range slirpBackends {
		t.Run(backend.name, func(t *testing.T) {
			testSlirpBackend(t, c, `{"slirp_backend": "`+backend.name+`"}`, backend, c.account.Uid)
		})
	}
	t.Run("forced_as_root", func(t *testing.T) {
		for _, backend := range slirpBackends {
			t.Run(backend.name, func(t *testing.T) {
				user := "0"
				if backend.name == "embedded" {
					user = strconv.Itoa(nobody)
				}
				testSlirpBackend(t, root, `{"force_slirp": true, "slirp_backend": "`+backend.name+`"}`, backend, user)
			})
		}
		t.Run("privileges", func(t *testing.T) { testSlirpPrivileges(t, root) })
	})
	t.Run("errors", func(t *testing.T) { testSlirpErrors(t, c) })
	t.Run("same_port", func(t *testing.T) { testSlirpSamePort(t, c, second) })
	t.Run("ping", func(t *testing.T) { testSlirpPing(t, c) })
	t.Run("tunnel", func(t *testing.T) { testSlirpTunnel(t, c) })
	t.Run("local_dns", func(t *testing.T) { testLocalDNS(t, c, second) })
	t.Run("outbound_interface", func(t *testing.T) { testSlirpOutboundInterface(t, c) })
	t.Run("missing_program", func(t *testing.T) { testMissingProgram(t, c) })
	t.Run("global_config", func(t *testing.T) { testGlobalConfig(t, c) })
	t.Run("failed_start", func(t *testing.T) { testFailedStart(t, c) })
	t.Run("unexpected_end", func(t *testing.T) { testUnexpectedEnd(t, c) })
	t.Run("without_ipv6", func(t *testing.T) { root.forEachUser(t, testWithoutIPv6) })
}

// nobody is the user ID of processes that need no privileges.
const nobody = 65534

// testSlirpBackend uses a session as programs do that know nothing about it. The user is that of the network stack.
func testSlirpBackend(t *testing.T, c palliumClient, network string, backend slirpBackend, user string) {
	check := c.newSessionCheck(t)
	before := c.networkState(t)
	s := c.start(t, network)
	c.expectState(t, before)
	stack := s.stack(t)
	if !strings.HasPrefix(stack.command, backend.command) || stack.user != user {
		t.Errorf("the user %s runs the network stack %q, want %s and %q", stack.user, stack.command, user, backend.command)
	}

	const size = 20_000_000
	script := fmt.Sprintf(`
		id -u
		curl="curl -sS --max-time 60"
		$curl https://ipv4.web.test; echo
		$curl https://ipv6.web.test; echo
		$curl http://ipv4.web.test/download/%[1]d | wc -c
		$curl http://ipv6.web.test/download/%[1]d | wc -c
		head -c %[1]d /dev/zero | $curl --data-binary @- http://ipv4.web.test/upload; echo
		head -c %[1]d /dev/zero | $curl --data-binary @- http://ipv6.web.test/upload; echo
		for protocol in +notcp +tcp; do
			dig +short $protocol @1.1.1.1 resolver.test A
			dig +short $protocol @2606:4700:4700::1111 resolver.test AAAA
		done
		dig +short large.test TXT | tr -d ' "\n' | wc -c`, size)
	uid := "0"
	if c.account != nil {
		uid = c.account.Uid
	}
	characters := strings.Repeat("large ", 667)[:4000]
	want := []string{
		uid, c.lab.Client.IPv4.String(), c.lab.Client.IPv6.String(), fmt.Sprint(size), fmt.Sprint(size), fmt.Sprint(size), fmt.Sprint(size),
		public4, public6, public4, public6, fmt.Sprint(len(strings.ReplaceAll(characters, " ", ""))),
	}
	c.pallium(t, "exec", s.profile, "sh", "-ec", script).expect(t, 0, strings.Join(want, "\n")+"\n", "")
	// Another session at the same time does not disturb this one.
	c.pallium(t, "exec", "--one-shot", s.profile, "curl", "-sS", "--max-time", "20", "https://"+services.WebIPv4Name).expect(
		t, 0, c.lab.Client.IPv4.String(), "")

	guest := s.host(t, 0)
	for _, server := range []string{echo4, echo6} {
		// Datagrams that are larger than an Ethernet frame need several packets.
		for _, size := range []int{0, 1, 1452, 1473, 9000, backend.datagram} {
			guest.expectEcho(t, server, echoPort, size)
		}
	}
	s.end()
	if text := s.text(); text != "ready\n" {
		t.Errorf("the session has written %q", text)
	}
	check.nothingRemains()
	c.expectState(t, before)
}

// testSlirpPrivileges checks that the network stack has less privileges than root.
func testSlirpPrivileges(t *testing.T, c palliumClient) {
	s := c.start(t, `{"force_slirp": true}`)
	c.expectUnprivileged(t, s.stack(t).pid)
	s.end()

	// The user does not need access to the file of pallium.
	path := copyProgram(t, "pallium")
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := c.lab.Client.Command(context.Background(), path, "--loglevel", "ERROR", "exec", `{"network": {"force_slirp": true}}`,
		"curl", "-sS", "--max-time", "20", "https://"+services.WebIPv4Name)
	runCommand(t, cmd, "").expect(t, 0, c.lab.Client.IPv4.String(), "")
}

// expectUnprivileged checks that a process, which pallium has started with root privileges, is the user nobody and does not
// have any of them.
func (c palliumClient) expectUnprivileged(t *testing.T, pid int) {
	t.Helper()
	process := fmt.Sprint("/proc/", pid)
	got := c.shell(t, "sed -nE 's/^(Cap(Prm|Eff|Amb)|Uid|Gid|Groups):\\s*(.*\\S|)\\s*$/\\1 \\3/p' "+process+"/status")
	const none, ids = "0000000000000000", "65534\t65534\t65534\t65534"
	if want := "Uid " + ids + "\nGid " + ids + "\nGroups \nCapPrm " + none + "\nCapEff " + none + "\nCapAmb " + none; got != want {
		t.Errorf("got the privileges\n%s\ninstead of\n%s", got, want)
	}
	// Other processes of the same user must not control it.
	if owner := c.shell(t, "stat -c %u "+process+"/mem"); owner != "0" {
		t.Errorf("the user %s has access to the memory", owner)
	}
}

// testSlirpErrors checks that programs learn why they cannot use a server.
func testSlirpErrors(t *testing.T, c palliumClient) {
	s := c.start(t, "{}")
	guest := s.host(t, 0)
	for _, server := range []string{echo4, echo6} {
		if conn, err := guest.connect(netip.AddrPortFrom(netip.MustParseAddr(server), 1), connectTimeout); err == nil {
			conn.Close()
			t.Errorf("a connection to a closed port of %s is possible", server)
		} else if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("got the error %v for a closed port", err)
		}
		conn := guest.dialUDP(t, server, 1)
		if _, err := conn.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(connectTimeout))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("got the error %v after a datagram to a closed port", err)
		}
	}
	// Only computers in the same network can use a broadcast address.
	conn := guest.dialUDP(t, network4+"255", echoPort)
	if _, err := conn.Write([]byte("test")); err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(connectTimeout))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.EHOSTUNREACH) {
		t.Errorf("got the error %v after a datagram to a broadcast address", err)
	}
	for _, server := range []string{network4 + "99", network6 + "99"} { // Nobody has these addresses.
		if conn, err := guest.connect(netip.AddrPortFrom(netip.MustParseAddr(server), 80), connectTimeout); err == nil {
			conn.Close()
			t.Errorf("a connection to %s is possible", server)
		} else if !errors.Is(err, syscall.EHOSTUNREACH) {
			t.Errorf("got the error %v for an address that does not exist", err)
		}
	}
}

// testSlirpSamePort interrupts connections, and always uses the same port for the next one immediately. The network stack
// must accept it although it may still deal with the previous one.
func testSlirpSamePort(t *testing.T, c palliumClient, server host) {
	const port, connections = 8080, 100
	server.listen(t, port)
	s := c.start(t, "{}")
	guest := s.host(t, 0)
	for _, address := range []string{echo4, echo6} {
		start := time.Now()
		for i := range connections {
			conn, err := guest.connect(netip.AddrPortFrom(netip.MustParseAddr(address), port), connectTimeout, fromPort(1234))
			if err != nil {
				t.Fatalf("the connection %d to %s is not possible: %v", i+1, address, err)
			}
			conn.Close()
		}
		// If the network stack ignores a request, the kernel repeats it after a second.
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Errorf("%d connections to %s have taken %v", connections, address, elapsed)
		}
	}
}

// testSlirpPing uses ping, which depends on the permissions of the user on the host.
func testSlirpPing(t *testing.T, c palliumClient) {
	const parameter = "/proc/sys/net/ipv4/ping_group_range"
	before := c.shell(t, "cat "+parameter)
	t.Cleanup(func() { c.shell(t, "echo '"+before+"' > "+parameter) })
	c.shell(t, "echo 0 2147483647 > "+parameter)
	s := c.start(t, "{}")
	ping := func(server string) outcome {
		t.Helper()
		return c.pallium(t, "exec", s.profile, "ping", "-n", "-c", "2", "-i", "0.2", "-s", "1452", "-W", "20", server)
	}
	for _, server := range []string{public4, public6} {
		if got := ping(server); got.status != 0 || !strings.Contains(got.stdout, "2 received") || got.stderr != "" {
			t.Errorf("got %+v", got)
		}
	}
	c.shell(t, "echo 1 0 > "+parameter) // nobody
	for server, want := range map[string]string{public4: "Packet filtered", public6: "Administratively prohibited"} {
		if got := ping(server); got.status != 1 || !strings.Contains(got.stdout, want) {
			t.Errorf("got %+v without the permission, want %q", got, want)
		}
	}
}

// testSlirpTunnel uses a VPN in the first hop, for example. A port of the session leads to its end.
func testSlirpTunnel(t *testing.T, c palliumClient) {
	s := c.start(t, `{
		"chain": [{"type": "dummy", "dns": ["`+public4+`"]}],
		"port_forwarding": {"local": ["tcp://127.0.0.1:1337:`+public4+`:80"]}
	}`)
	s.useTunnel(t)
	tunnel := c.lab.WireGuard
	s.host(t, 1).expectSeenAs(t, public4, tunnel.IPv4)
	s.host(t, 1).expectSeenAs(t, public6, tunnel.IPv6)
	if got := c.shell(t, "curl -sS --max-time 20 http://127.0.0.1:1337"); got != tunnel.IPv4.String() {
		t.Errorf("the server sees the address %s through the forwarded port, want %s", got, tunnel.IPv4)
	}
}

// testLocalDNS uses DNS servers that the programs of a session cannot reach directly. Many systems have one on the
// loopback interface, which only answers the host itself. The router of a small network, which is the second one in this
// case, can have a link-local address.
func testLocalDNS(t *testing.T, c palliumClient, router host) {
	c.logLevel = "WARNING"
	const path = "/etc/resolv.conf"
	before := c.shell(t, "cat "+path)
	t.Cleanup(func() { c.shell(t, "echo '"+before+"' > "+path) })
	server := func(h host, options string) {
		pidFile := filepath.Join(t.TempDir(), "pid")
		h.shell(t, "dnsmasq --conf-file=/dev/null --user=root --no-resolv --no-hosts --bind-interfaces --pid-file="+pidFile+" "+options)
		t.Cleanup(func() { h.shell(t, "kill $(cat "+pidFile+")") })
	}
	server(c.host, "--listen-address=127.0.0.1,127.0.0.53 --server="+c.lab.DNS.Provider.IPv4.String())
	// In a virtual machine, the DNS server of the host often has the same address as that of the external programs.
	const ofTool = "10.0.2.3"
	router.shell(t, "ip address add "+ofTool+"/32 dev lo")
	c.shell(t, "ip route add "+ofTool+" via "+echo4)
	server(router, "--interface=eth0 --listen-address="+ofTool+" --address=/web.test/"+c.lab.Web.IPv4.String())
	linkLocal := router.shell(t, "ip -6 -oneline address show dev eth0 scope link | tr -s ' ' | cut -d ' ' -f 4 | cut -d / -f 1") + "%eth1"
	const lookup = "getent ahostsv4 web.test | cut -d ' ' -f 1 | sort -u; dig +tcp +short web.test"
	const options = "options attempts:3\n"
	setServer := func(content string) {
		t.Helper()
		c.shell(t, "rm -f "+path)
		if content != "" {
			c.shell(t, "printf %s '"+content+"' > "+path)
		}
	}

	const embedded, slirp4netns, slirpnetstack = "embedded", "slirp4netns", "slirpnetstack"
	for name, test := range map[string]struct {
		content             string // of resolv.conf on the host; if it is empty, there is no such file
		version, toolServer string
		chain               string
		backends            []string
	}{
		"loopback": {
			options + "nameserver 127.0.0.53\n", "4", ofTool, `{"type": "dummy"}, {"type": "dummy"}`,
			[]string{embedded, slirp4netns, slirpnetstack},
		},
		// The external program slirpnetstack does not support such addresses.
		"link-local":      {options + "nameserver " + linkLocal + "\n", "6", "fd00::3", "", []string{embedded, slirp4netns}},
		"address of tool": {options + "nameserver " + ofTool + "\n", "4", ofTool, "", []string{embedded, slirp4netns, slirpnetstack}},
		// The program itself uses the address of the second server, and only the host reaches the first one.
		"address of tool after loopback": {
			options + "nameserver 127.0.0.53\nnameserver " + ofTool + "\n", "4", ofTool, "", []string{slirp4netns, slirpnetstack},
		},
		// In these cases, the C library uses the server of the host itself, but slirp4netns does not.
		"no server": {options, "4", ofTool, "", []string{embedded, slirpnetstack}},
		"no file":   {"", "4", ofTool, "", []string{embedded}},
	} {
		setServer(test.content)
		for _, backend := range test.backends {
			t.Run(strings.ReplaceAll(name, " ", "_")+"/"+backend, func(t *testing.T) {
				// The server is reachable although it is not in one of the networks.
				s := c.start(t, `{"chain": [`+test.chain+`], "slirp_backend": "`+backend+`", "routes": ["198.51.100.0/24", "`+ofTool+`/32"]}`)
				c.pallium(t, "exec", s.profile, "sh", "-ec", lookup).expect(t, 0, strings.Repeat(c.lab.Web.IPv4.String()+"\n", 2), "")
				server := test.toolServer // The program has its own network.
				if backend == embedded && !strings.Contains(test.content, server) {
					// The stack has the address before that of the session.
					server = s.exec(t, 0, `ip "-$1" -oneline address show dev previous scope global |
						tr -s ' ' | cut -d ' ' -f 4 | sed 's,2/.*,1,'`, test.version)
				}
				want := "nameserver " + server
				if test.content != "" {
					want = options + want
				}
				for index := range s.state(t).Chain {
					if got := s.exec(t, index, "cat "+path); got != want {
						t.Errorf("the file resolv.conf of hop %d contains %q, want %q", index, got, want)
					}
				}
				s.end()
				if text := s.text(); text != "ready\n" {
					t.Errorf("the session has written %q", text)
				}
			})
		}
	}

	// In these cases, nobody can pass on the queries, not even at the address of a network stack.
	const script = "cat " + path + `
		if dig +time=2 +tries=1 "@$(ip -4 route show default | cut -d ' ' -f 3)" web.test > /dev/null; then echo reachable; fi`
	root := c
	root.account = nil
	for _, test := range []struct {
		client           palliumClient
		network, content string
	}{
		{root, "{}", "nameserver 127.0.0.53\n" + options},
		{root, "{}", options},
		{c, `{"slirp_backend": "slirpnetstack"}`, "nameserver " + linkLocal + "\n" + options},
		{c, `{"slirp_backend": "slirp4netns"}`, options},
		// The queries would leave the host through another interface than the session.
		{c, `{"outbound_interface": "eth1"}`, "nameserver 127.0.0.53\n" + options},
	} {
		setServer(test.content)
		run := func(network string) outcome {
			return test.client.pallium(t, "exec", "--one-shot", `{"network": `+network+`}`, "sh", "-ec", script)
		}
		got := run(test.network)
		if got.status != 0 || got.stdout != test.content || !strings.Contains(got.stderr, "Programs may be unable to look up names") {
			t.Errorf("%s: got %+v, want the content %q and a warning", test.network, got, test.content)
		}
		run(`{"chain": [{"type": "dummy", "dns": ["`+public4+`"]}, {"type": "dummy"}]}`).expect(t, 0, "nameserver "+public4+"\n", "")
	}
}

// testSlirpOutboundInterface lets a session use another interface than the other programs of the host.
func testSlirpOutboundInterface(t *testing.T, c palliumClient) {
	s := c.start(t, `{"outbound_interface": "eth1"}`)
	guest := s.host(t, 0)
	guest.expectSeenAs(t, public4, netip.MustParseAddr(second4))
	guest.expectSeenAs(t, public6, netip.MustParseAddr(second6))
	guest.expectEcho(t, echo4, echoPort, 1)
	c.expectSeenAs(t, public4, c.lab.Client.IPv4)

	// The traffic does not use another interface if this one does not work.
	c.shell(t, "ip link set eth1 down")
	guest.expectUnreachable(t, public4+":80")
	guest.expectUnreachable(t, "["+public6+"]:80")
	c.shell(t, fmt.Sprintf(`ip link set eth1 up; ip address add %s/64 dev eth1 nodad
		ip -4 route add default via %s metric 5000; ip -6 route add default via %s metric 5000`, second6, echo4, echo6))
	c.waitForLink(t, "eth1")
	s.end()

	for network, want := range map[string]string{
		`{"outbound_interface": "missing"}`: "cannot set up hop 0 (dummy): cannot start the user-mode network stack: cannot use the " +
			"network interface missing: no such device",
		`{"outbound_interface": "eth1", "slirp_backend": "slirp4netns"}`: "invalid profile: network.outbound_interface: requires the " +
			`embedded network stack, not "slirp4netns"`,
	} {
		c.pallium(t, "exec", `{"network": `+network+`}`, "true").expect(t, 1, "", "Error: "+want+"\n")
	}
	c.expectNoSession(t)
}

// testMissingProgram checks which external program a session uses if not all of them are installed.
func testMissingProgram(t *testing.T, c palliumClient) {
	hide := func(path string) {
		c.shell(t, "mount --bind /dev/null "+path)
		t.Cleanup(func() { c.shell(t, "umount "+path) })
	}
	expect := func(want string) {
		t.Helper()
		s := c.start(t, `{"slirp_backend": "external"}`)
		if got := s.stack(t).command; !strings.HasPrefix(got, want+" ") {
			t.Errorf("the network stack is %q, want %s", got, want)
		}
		s.end()
	}
	const missing = `the program "%s" is needed, but it is not installed: executable file not found in $PATH`
	expectErrors := func(backend string, programs ...string) {
		t.Helper()
		var want []string
		for _, program := range programs {
			want = append(want, fmt.Sprintf(missing, program))
		}
		c.pallium(t, "exec", `{"network": {"slirp_backend": "`+backend+`"}}`, "true").expect(t, 1, "",
			"Error: cannot set up hop 0 (dummy): "+strings.Join(want, "\n")+"\n")
		c.expectNoSession(t)
	}
	expect("/usr/local/bin/slirpnetstack")
	hide("/usr/local/bin/slirpnetstack")
	expect("/usr/bin/slirp4netns")
	expectErrors("slirpnetstack", "slirpnetstack")
	hide("/usr/bin/slirp4netns")
	expectErrors("external", "slirpnetstack", "slirp4netns")
	c.pallium(t, "exec", "{}", "true").expect(t, 0, "", "") // This does not need any of them.
}

// setPrograms creates a global configuration, in which the given shell scripts replace programs.
func (c palliumClient) setPrograms(t *testing.T, scripts map[string]string) {
	t.Helper()
	directory := sharedDir(t)
	var paths []string
	for name, script := range scripts {
		path := filepath.Join(directory, name)
		writeFile(t, path, "#!/bin/sh\n"+script+"\n")
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, fmt.Sprintf("%q: %q", name, path))
	}
	t.Cleanup(func() { c.shell(t, "rm /etc/pallium/global.json") })
	c.shell(t, `mkdir -p /etc/pallium; echo '{"paths": {`+strings.Join(paths, ", ")+`}}' > /etc/pallium/global.json`)
}

// testGlobalConfig replaces the external programs.
func testGlobalConfig(t *testing.T, c palliumClient) {
	c.setPrograms(t, map[string]string{
		"slirpnetstack": `exec env REPLACED=yes slirpnetstack "$@"`,
		"slirp4netns":   `exec env REPLACED=yes slirp4netns "$@"`,
	})
	for _, backend := range slirpBackends[1:] {
		s := c.start(t, `{"slirp_backend": "`+backend.name+`"}`)
		s.host(t, 0).expectSeenAs(t, public4, c.lab.Client.IPv4)
		if variables := c.shell(t, fmt.Sprintf("tr '\\0' '\\n' < /proc/%d/environ", s.stack(t).pid)); !strings.Contains(variables, "REPLACED=yes") {
			t.Errorf("%s: the session does not use the program from the global configuration", backend.name)
		}
		s.end()
	}
}

// testFailedStart replaces the external programs by some that do not work.
func testFailedStart(t *testing.T, c palliumClient) {
	check := c.newSessionCheck(t)
	c.setPrograms(t, map[string]string{
		"slirpnetstack": `echo "the reason" >&2; echo "another line"; exit 3`,
		"slirp4netns":   "exec sleep 1121",
	})
	c.pallium(t, "exec", `{"network": {"slirp_backend": "external"}}`, "true").expect(t, 1, "",
		"Error: cannot set up hop 0 (dummy): cannot start slirpnetstack: slirpnetstack has ended: exit status 3\nthe reason\nanother line\n")
	check.nothingRemains()

	// The user does not have to wait for a program that never becomes ready.
	f := startProcess(t, c.command("exec", `{"network": {"slirp_backend": "slirp4netns"}}`, "true"), nil)
	f.whileRunning(func() error {
		if c.shell(t, "pgrep -f 'sleep 1121' || true") == "" {
			return errors.New("the program does not run")
		}
		return nil
	})
	f.signal(syscall.SIGINT)
	if status := f.wait(); status != 128+int(syscall.SIGINT) || f.text() != "Interrupted.\n" {
		t.Errorf("got the status %d and the output %q", status, f.text())
	}
	check.nothingRemains()
}

// testUnexpectedEnd kills the network stack. A session without a network does not fulfill its purpose.
func testUnexpectedEnd(t *testing.T, c palliumClient) {
	check := c.newSessionCheck(t)
	for _, backend := range slirpBackends {
		s := c.start(t, `{"slirp_backend": "`+backend.name+`"}`)
		kill(t, s.stack(t).pid, syscall.SIGKILL)
		want := "ready\nError: the session has lost its connection to the network: " + backend.program + " has ended: signal: killed\n"
		if status := s.wait(); status != 1 || !strings.HasPrefix(s.text(), want) {
			t.Errorf("%s: got the status %d and the output %q, want %q", backend.name, status, s.text(), want)
		}
		check.nothingRemains()

		// It must not survive its session either.
		s = c.start(t, `{"slirp_backend": "`+backend.name+`"}`)
		kill(t, s.state(t).PID, syscall.SIGKILL)
		if status := s.wait(); status != 1 {
			t.Errorf("%s: got the status %d after the end of the supervisor", backend.name, status)
		}
		check.nothingRemainsSoon(files)
		c.pallium(t, "exec", "{}", "true").expect(t, 0, "", "") // removes the files
		check.nothingRemains()
	}
}

// testWithoutIPv6 uses a host that cannot reach the internet with IPv6, at first only through one of its interfaces.
// Programs must not try it, because they would have to wait.
func testWithoutIPv6(t *testing.T, c palliumClient) {
	deleteRoute := func(name string) {
		route := c.shell(t, "ip -6 route show default dev "+name) + " dev " + name
		c.shell(t, "ip -6 route delete "+route)
		t.Cleanup(func() { c.shell(t, "ip -6 route add "+route) })
	}
	start := func(network string) clientSession {
		t.Helper()
		s := c.start(t, network)
		if route := s.exec(t, 0, "ip -6 route show default"); route != "" {
			t.Errorf("%s: the session has the route %s", network, route)
		}
		return s
	}
	deleteRoute("eth1")
	s := start(`{"outbound_interface": "eth1"}`)
	s.host(t, 0).expectSeenAs(t, public4, netip.MustParseAddr(second4))
	s.end()

	deleteRoute("eth0")
	s = start("{}")
	s.host(t, 0).expectSeenAs(t, public4, c.lab.Client.IPv4)
	c.pallium(t, "exec", s.profile, "ping", "-c", "1", public6).expect(t, 2, "", "ping: connect: Network is unreachable\n")
	s.end()
	// The profile can still contain networks that the host reaches.
	s = c.start(t, `{"routes": ["1.0.0.0/8", "`+network6+`/64"]}`)
	s.host(t, 0).expectEcho(t, echo6, echoPort, 100)
}

// stackProcess is the process of a network stack.
type stackProcess struct {
	pid           int
	user, command string
}

// stack returns the network stack of the session, which is the only process on the host apart from those of the sets.
func (s clientSession) stack(t *testing.T) stackProcess {
	t.Helper()
	out := s.client.shell(t, fmt.Sprint("ps -o pid=,uid=,args= --ppid ", s.state(t).PID))
	var found []stackProcess
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			t.Fatal(err)
		}
		if command := strings.Join(fields[2:], " "); command != "pallium internal init" {
			found = append(found, stackProcess{pid, fields[1], command})
		}
	}
	if len(found) != 1 {
		t.Fatalf("the session has these processes, want one network stack:\n%s", out)
	}
	return found[0]
}

// newSessionCheck starts a check for the sessions of the user. Some files remain after the first one.
func (c palliumClient) newSessionCheck(t *testing.T) *leakCheck {
	t.Helper()
	c.pallium(t, "exec", "{}", "true").expect(t, 0, "", "")
	return newLeakCheck(t, c.sessions(t))
}

// serveEcho starts a server on the host that returns all datagrams to their senders.
func (h host) serveEcho(t *testing.T) {
	t.Helper()
	var conn net.PacketConn
	err := h.Do(func() (err error) {
		conn, err = net.ListenPacket("udp", fmt.Sprint(":", echoPort))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1<<16)
		for {
			size, client, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			conn.WriteTo(buffer[:size], client)
		}
	}()
}

// dialUDP returns a socket on the host that exchanges datagrams with a server.
func (h host) dialUDP(t *testing.T, server string, port uint16) net.Conn {
	t.Helper()
	var conn net.Conn
	err := h.Do(func() (err error) {
		conn, err = net.Dial("udp", netip.AddrPortFrom(netip.MustParseAddr(server), port).String())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// expectEcho checks that an echo server receives a datagram of the given size, and that its answer arrives.
func (h host) expectEcho(t *testing.T, server string, port uint16, size int) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	expectAnswer(t, h.dialUDP(t, server, port), data)
}

// expectAnswer checks that an echo server returns a datagram.
func expectAnswer(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	buffer := make([]byte, 1<<16)
	eventually(t, func() error { // Datagrams can get lost.
		if _, err := conn.Write(data); err != nil {
			return err
		}
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		size, err := conn.Read(buffer)
		if err != nil {
			return fmt.Errorf("there is no answer to a datagram of %d bytes to %s: %w", len(data), conn.RemoteAddr(), err)
		}
		if !bytes.Equal(buffer[:size], data) {
			return fmt.Errorf("the answer of %s to %d bytes contains %d different ones", conn.RemoteAddr(), len(data), size)
		}
		return nil
	})
}
