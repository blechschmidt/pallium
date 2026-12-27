package integration

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/test/services"
)

// The following tests run the program pallium on the client of a lab, as root and as an ordinary user.

// palliumClient is the client of a lab.
type palliumClient struct {
	host
	lab *services.Lab
	// account is the user who runs pallium. If it is nil, this is root.
	account *user.User
	// logLevel is the value of the option --loglevel. By default, there are no warnings.
	logLevel string
	// emptyRoot is the path of a mount namespace from newEmptyRoot if pallium runs in one.
	emptyRoot string
	// isThisMachine means that pallium runs on the virtual machine itself instead. See onThisMachine.
	isThisMachine bool
}

// newPalliumClient starts a lab. The user of the client is root.
func newPalliumClient(t *testing.T, names ...services.Service) palliumClient {
	t.Helper()
	lab := services.Start(t, names...)
	return palliumClient{host: clientOf(lab), lab: lab}
}

// asTester returns the same client for the user tester, who has no root privileges.
func (c palliumClient) asTester(t *testing.T) palliumClient {
	t.Helper()
	c.account = testerAccount(t)
	return c
}

// forEachUser runs a test as root and as an ordinary user, whose sessions use a network stack in user space.
func (c palliumClient) forEachUser(t *testing.T, test func(*testing.T, palliumClient)) {
	t.Helper()
	t.Run("root", func(t *testing.T) { test(t, c) })
	t.Run("tester", func(t *testing.T) { test(t, c.asTester(t)) })
}

// command returns a command that runs pallium.
func (c palliumClient) command(args ...string) *exec.Cmd {
	args = append([]string{"--loglevel", cmp.Or(c.logLevel, "ERROR")}, args...)
	if c.emptyRoot != "" {
		return c.commandInEmptyRoot(args)
	}
	return c.program("pallium", args...)
}

// program returns a command that runs a program as the user who also runs pallium.
func (c palliumClient) program(name string, args ...string) *exec.Cmd {
	if c.isThisMachine {
		return exec.Command(name, args...)
	}
	if c.account == nil {
		return c.lab.Client.Command(context.Background(), name, args...)
	}
	cmd := c.lab.Client.CommandAs(context.Background(), c.account, name, args...)
	cmd.Dir = c.account.HomeDir
	return cmd
}

// sessions returns the directory with the state of the sessions.
func (c palliumClient) sessions(t *testing.T) string {
	t.Helper()
	if c.account == nil {
		return runtimeDir(t)
	}
	return filepath.Join("/run/user", c.account.Uid, "pallium")
}

// pallium runs pallium without input until its end.
func (c palliumClient) pallium(t *testing.T, args ...string) outcome {
	t.Helper()
	return runCommand(t, c.command(args...), "")
}

// ownDir returns a temporary directory that belongs to the user.
func (c palliumClient) ownDir(t *testing.T) string {
	t.Helper()
	directory := sharedDir(t)
	if c.account != nil {
		owner := lookupTester(t)
		if err := os.Chown(directory, int(owner.Uid), int(owner.Gid)); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

// writeOwn creates a file that only the user can read, and returns its path.
func (c palliumClient) writeOwn(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(c.ownDir(t), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.account != nil {
		owner := lookupTester(t)
		if err := os.Chown(path, int(owner.Uid), int(owner.Gid)); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// configDir returns the directory with the profiles and the virtual users of the user.
func (c palliumClient) configDir() string {
	if c.account == nil {
		return "/etc/pallium" // of the client
	}
	return filepath.Join(c.account.HomeDir, ".config/pallium")
}

// addProfile creates a profile that the user can select by its name until the end of the test, and returns its path.
func (c palliumClient) addProfile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(c.configDir(), "profiles", name+".json")
	runCommand(t, c.program("sh", "-ec", `mkdir -p "$(dirname "$0")"; cat > "$0"`, path), content).expect(t, 0, "", "")
	t.Cleanup(func() { runCommand(t, c.program("rm", path), "").expect(t, 0, "", "") })
	return path
}

// newProfile creates a profile with the given properties of the network, and returns its path. The command writes "ready"
// and waits.
func newProfile(t *testing.T, network string) string {
	t.Helper()
	var properties struct {
		Bridge struct {
			Routes []netip.Prefix `json:"routes"`
		} `json:"bridge"`
	}
	json.Unmarshal([]byte(network), &properties) // Some profiles contain mistakes.
	requireTimerFor(t, properties.Bridge.Routes)
	path := filepath.Join(sharedDir(t), "profile.json")
	writeFile(t, path, `{"network": `+network+`, "run": {"command": "echo ready; exec sleep 1120"}}`)
	return path
}

// clientSession is a running session on the client.
type clientSession struct {
	client  palliumClient
	profile string
	*frontEnd
}

// start starts a session with the given properties of the network. It ends at the end of the test, or with its method end.
func (c palliumClient) start(t *testing.T, network string) clientSession {
	t.Helper()
	s := clientSession{c, newProfile(t, network), nil}
	s.frontEnd = startProcess(t, c.command("run", s.profile), nil)
	t.Cleanup(s.end)
	s.waitForText("ready\n")
	return s
}

// exec runs a script as root in one of the namespaces of the session and returns its output. The script must not fail.
func (s clientSession) exec(t *testing.T, namespace int, script string, args ...string) string {
	t.Helper()
	options := []string{"exec", "--root", fmt.Sprint("--namespace=", namespace), s.profile, "sh", "-ec", script, "sh"}
	got := s.client.pallium(t, append(options, args...)...)
	if got.status != 0 {
		t.Fatalf("the script %q has failed: %+v", script, got)
	}
	return strings.TrimSpace(got.stdout)
}

// state returns the state of the session.
func (s clientSession) state(t *testing.T) sessionState {
	t.Helper()
	return stateIn(t, s.client.sessions(t), s.profile, 0)
}

// host returns one of the network namespaces of the session as a host.
func (s clientSession) host(t *testing.T, index int) host {
	t.Helper()
	path := s.state(t).Chain[index].Netns.FD
	return host{networkNamespace(path), func(t *testing.T, script string) string {
		t.Helper()
		return s.exec(t, index, script)
	}}
}

// networkNamespace is the path of a network namespace.
type networkNamespace string

// Do implements [network.Space].
func (n networkNamespace) Do(f func() error) error {
	result := make(chan error)
	go func() {
		result <- func() error {
			runtime.LockOSThread()
			own, err := os.Open("/proc/thread-self/ns/net")
			if err != nil {
				return err
			}
			defer own.Close()
			other, err := os.Open(string(n))
			if err != nil {
				return err
			}
			defer other.Close()
			if err := unix.Setns(int(other.Fd()), unix.CLONE_NEWNET); err != nil {
				return err
			}
			err = f()
			if unix.Setns(int(own.Fd()), unix.CLONE_NEWNET) == nil {
				runtime.UnlockOSThread() // Otherwise, the thread ends together with the goroutine.
			}
			return err
		}()
	}()
	return <-result
}

// useTunnel lets the first hop use the internet only through the WireGuard server of the lab, so that a web server can
// distinguish the packets of the session from others.
func (s clientSession) useTunnel(t *testing.T) {
	t.Helper()
	server := s.client.lab.WireGuard
	config, err := os.ReadFile(server.ConfigFile) // Only root can read it.
	if err != nil {
		t.Fatal(err)
	}
	s.exec(t, 0, `
		ip route add "$1" via $(ip -4 route show default | cut -d ' ' -f 3)
		ip -4 route delete default; ip -6 route delete default
		ip link add tunnel type wireguard
		echo "$2" | grep -vE '^(Address|DNS|MTU) = ' | wg setconf tunnel /dev/stdin
		for address in $(echo "$2" | sed -n 's/^Address = //p' | tr -d ,); do ip address add "$address" dev tunnel; done
		ip link set tunnel up; ip -4 route add default dev tunnel; ip -6 route add default dev tunnel`,
		server.IPv4.String(), string(config))
}

// TestNoChain checks sessions without any hop. If it fails, most of the other tests fail as well.
func TestNoChain(t *testing.T) { newPalliumClient(t).forEachUser(t, testNoChain) }

func testNoChain(t *testing.T, c palliumClient) {
	profile := filepath.Join(sharedDir(t), "empty.json")
	writeFile(t, profile, "{}")
	fetch := func(t *testing.T, url string, want netip.Addr) {
		t.Helper()
		for _, name := range []string{profile, "{}"} {
			c.pallium(t, "exec", "--one-shot", name, "curl", "-sS", "--max-time", "20", url).expect(t, 0, want.String(), "")
		}
	}

	t.Run("without_dns", func(t *testing.T) {
		c.expectRestored(t)
		fetch(t, "https://"+public4, c.lab.Client.IPv4)
		fetch(t, "https://["+public6+"]", c.lab.Client.IPv6)
	})
	t.Run("with_dns", func(t *testing.T) {
		c.expectRestored(t)
		fetch(t, "https://"+services.WebIPv4Name, c.lab.Client.IPv4)
		fetch(t, "https://"+services.WebIPv6Name, c.lab.Client.IPv6)
	})
	t.Run("namespaces", func(t *testing.T) {
		const script = "for name in cgroup ipc mnt net pid time user uts; do readlink /proc/self/ns/$name; done"
		outside := strings.Fields(c.shell(t, script))
		inside := strings.Fields(c.pallium(t, "exec", "--one-shot", profile, "sh", "-c", script).stdout)
		var own []string
		for i, namespace := range inside {
			if namespace != outside[i] {
				own = append(own, strings.SplitN(namespace, ":", 2)[0])
			}
		}
		want := "ipc mnt net pid uts"
		if c.account != nil {
			want = "ipc mnt net pid user uts"
		}
		if got := strings.Join(own, " "); got != want {
			t.Errorf("the session has its own namespaces of the types %s, want %s", got, want)
		}
		s := c.start(t, "{}")
		if hops := s.state(t).Chain; len(hops) != 1 {
			t.Errorf("the session has %d sets of namespaces", len(hops))
		}
	})
}

func TestChain(t *testing.T) {
	newPalliumClient(t, services.SOCKS, services.HTTPProxy).forEachUser(t, testChain)
}

func testChain(t *testing.T, c palliumClient) {
	t.Run("dummy", func(t *testing.T) {
		c.expectRestored(t)
		// Every hop is a router on the way to the web server. The host is one as well, unless a network stack in user space
		// connects the first hop.
		for network, hops := range map[string]int{
			`{"chain": [{"type": "dummy"}]}`:                                       1,
			`{"chain": [{"type": "dummy"}, {"type": "dummy"}, {"type": "dummy"}]}`: 3,
		} {
			s := c.start(t, network)
			if got := len(s.state(t).Chain); got != hops {
				t.Errorf("%s: the session has %d sets of namespaces", network, got)
			}
			for index := range hops {
				s.host(t, index).expectSeenAs(t, public4, c.lab.Client.IPv4)
				s.host(t, index).expectSeenAs(t, public6, c.lab.Client.IPv6)
				var routers, want []string
				for previous := index - 1; previous >= 0; previous-- {
					want = append(want, s.exec(t, previous, "ip -4 -oneline address show next | tr -s ' ' | cut -d ' ' -f 4 | cut -d / -f 1"))
				}
				if c.account == nil {
					want = append(want, c.shell(t, "ip -4 -oneline address show pallium0 | tr -s ' ' | cut -d ' ' -f 4 | cut -d / -f 1"))
				}
				mtu := "1500"
				if c.account != nil {
					mtu = "65520" // The packets never leave the host.
				}
				if out := s.exec(t, index, "ip -oneline link show previous"); !strings.Contains(out, " mtu "+mtu+" ") {
					t.Errorf("%s: want an interface with the MTU %s in namespace %d: %s", network, mtu, index, out)
				}
				for ttl := 1; ttl <= len(want); ttl++ {
					out := s.exec(t, index, `ping -n -c 1 -W 20 -t "$1" "$2" | sed -n 's/^From \([^ ]*\) .*Time to live exceeded/\1/p'`, fmt.Sprint(ttl), public4)
					routers = append(routers, out)
				}
				if !slices.Equal(routers, want) {
					t.Errorf("%s: the packets of namespace %d take the way %v, want %v", network, index, routers, want)
				}
			}
			s.end()
		}
	})

	t.Run("dummy_dns", func(t *testing.T) {
		// The servers of a hop are for those behind it.
		s := c.start(t, `{"chain": [{"type": "dummy", "dns": ["`+public4+`"]}, {"type": "dummy", "dns": ["`+public6+`"]}]}`)
		for index, want := range []string{"", "nameserver " + public4, "nameserver " + public6} {
			if want == "" {
				want = c.shell(t, "cat /etc/resolv.conf")
			}
			if got := s.exec(t, index, "cat /etc/resolv.conf"); got != want {
				t.Errorf("the file resolv.conf of hop %d contains %q, want %q", index, got, want)
			}
		}
		if got := s.exec(t, 1, "getent ahostsv4 "+services.WebName+" | cut -d ' ' -f 1 | sort -u"); got != c.lab.Web.IPv4.String() {
			t.Errorf("got the address %q", got)
		}
		if queries := c.lab.DNS.Queries(); len(queries) == 0 || queries[len(queries)-1].Server.String() != public4 {
			t.Errorf("the DNS server has not been asked: %+v", queries)
		}
	})

	t.Run("order", func(t *testing.T) {
		// Each proxy only sees the one before it, and the web server only the last one.
		socks, http := c.lab.SOCKS, c.lab.HTTPProxy
		for name, test := range map[string]struct {
			hops                      []object
			exit                      services.Addresses
			first                     netip.Addr
			socksClients, httpClients []netip.Addr
		}{
			"SOCKS, HTTP": {
				[]object{socksHop(c.lab, socks.IPv4), httpHop(c.lab, http.IPv6)}, http.Addresses, socks.IPv4,
				[]netip.Addr{c.lab.Client.IPv4}, []netip.Addr{socks.IPv6},
			},
			"HTTP, SOCKS": {
				[]object{httpHop(c.lab, http.IPv6), socksHop(c.lab, socks.IPv4)}, socks.Addresses, http.IPv6,
				[]netip.Addr{http.IPv4}, []netip.Addr{c.lab.Client.IPv6},
			},
			"SOCKS, dummy, HTTP, SOCKS": {
				[]object{socksHop(c.lab, socks.IPv6), {"type": "dummy"}, httpHop(c.lab, http.IPv4), socksHop(c.lab, socks.IPv6)},
				socks.Addresses, socks.IPv6, []netip.Addr{c.lab.Client.IPv6, http.IPv6}, []netip.Addr{socks.IPv4},
			},
		} {
			t.Run(name, func(t *testing.T) {
				atSOCKS, atHTTP := c.lab.CaptureServer(t, services.SOCKS), c.lab.CaptureServer(t, services.HTTPProxy)
				last := len(test.hops) - 1
				test.hops[last] = test.hops[last].with("dns", []string{public4})
				c.testNames(t, chainOf(test.hops...), "tcp", test.exit, test.first)
				for server, clients := range map[string][2][]netip.Addr{
					"SOCKS": {atSOCKS.Clients(t, socks.Port), test.socksClients}, "HTTP": {atHTTP.Clients(t, http.Port), test.httpClients},
				} {
					if !slices.Equal(clients[0], clients[1]) {
						t.Errorf("the %s proxy has got packets from %v, want %v", server, clients[0], clients[1])
					}
				}
			})
		}
	})
}

// TestEtc checks that changes in /etc have no effect outside of the namespaces of a hop.
func TestEtc(t *testing.T) { newPalliumClient(t).forEachUser(t, testEtc) }

func testEtc(t *testing.T, c palliumClient) {
	const script = "cat /etc/resolv.conf /etc/hosts; ls /etc | wc -l"
	before := c.shell(t, script)
	s := c.start(t, `{"chain": [{"type": "dummy"}, {"type": "dummy"}]}`)
	first := s.exec(t, 0, script)
	s.exec(t, 1, `echo changed > /etc/resolv.conf; touch /etc/new-file
		(cat /etc/hosts; echo changed) > /etc/hosts.new; mv /etc/hosts.new /etc/hosts`)
	if got := s.exec(t, 1, script); got == before || !strings.HasPrefix(got, "changed\n") {
		t.Errorf("the changes have no effect: %q", got)
	}
	if got := s.exec(t, 0, script); got != first {
		t.Errorf("another hop has got the changes: %q", got)
	}
	s.end()
	if got := c.shell(t, script); got != before {
		t.Errorf("the system has got the changes: %q", got)
	}
}

// TestRoutes restricts the networks that a program can reach.
func TestRoutes(t *testing.T) { newPalliumClient(t).forEachUser(t, testRoutes) }

func testRoutes(t *testing.T, c palliumClient) {
	s := c.start(t, `{"chain": [{"type": "dummy"}, {"type": "dummy"}], "routes": ["1.0.0.0/8", "2001:db8:192::/64"]}`)
	last := s.host(t, 1)
	last.expectSeenAs(t, public4, c.lab.Client.IPv4)
	last.expectSeenAs(t, reserved6, c.lab.Client.IPv6)
	last.expectUnreachable(t, reserved4+":80")
	last.expectUnreachable(t, "["+public6+"]:80")
	s.host(t, 0).expectSeenAs(t, reserved4, c.lab.Client.IPv4)
	s.end()

	s = c.start(t, `{"routes": []}`)
	s.host(t, 0).expectUnreachable(t, public4+":80")
	s.host(t, 0).expectUnreachable(t, "["+public6+"]:80")
}

// TestProfileBridge checks that the properties of the bridge in a profile have an effect. [TestBridge] contains the
// details.
func TestProfileBridge(t *testing.T) {
	c := newPalliumClient(t, services.WireGuard)
	client, tunnel := c.lab.Client.Addresses, c.lab.WireGuard.Addresses
	run := func(name string, test func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			c.expectRestored(t)
			test(t)
		})
	}
	start := func(t *testing.T, bridge string) clientSession {
		t.Helper()
		s := c.start(t, `{"chain": [{"type": "dummy", "dns": ["`+public4+`"]}], "bridge": {`+bridge+`}}`)
		s.useTunnel(t)
		return s
	}

	run("name", func(t *testing.T) {
		s := start(t, `"name": "vpn"`)
		c.expectSeenAs(t, public4, client.IPv4)
		gateway := s.exec(t, -1, "ip -4 -oneline address show bridge | tr -s ' ' | cut -d ' ' -f 4 | cut -d / -f 1")
		c.shell(t, "ip route add "+public4+" dev vpn via "+gateway)
		c.expectSeenAs(t, public4, tunnel.IPv4)
	})
	run("generated_name", func(t *testing.T) {
		s := start(t, "")
		c.shell(t, "ip link show pallium0; ip link show pallium1")
		s.end()
		if out := c.shell(t, "ip link show pallium1 2>&1 || true"); !strings.Contains(out, "does not exist") {
			t.Errorf("the bridge still exists:\n%s", out)
		}
	})
	run("routes", func(t *testing.T) {
		start(t, `"routes": ["1.0.0.0/8", "`+public6+`/128", "192.0.2.0/24"]`)
		c.expectSeenAs(t, public4, tunnel.IPv4)
		c.expectSeenAs(t, public6, tunnel.IPv6)
		c.expectSeenAs(t, reserved4, client.IPv4) // because of "reserved_bypass"
		c.expectSeenAs(t, reserved6, client.IPv6)
	})
	run("reserved_bypass", func(t *testing.T) {
		start(t, `"routes": ["0.0.0.0/0", "::/0"], "reserved_bypass": false`)
		for server, want := range map[string]netip.Addr{public4: tunnel.IPv4, public6: tunnel.IPv6, reserved4: tunnel.IPv4, reserved6: tunnel.IPv6} {
			c.expectSeenAs(t, server, want)
		}
	})
	run("force_slirp", func(t *testing.T) {
		// The network stack is a program of the host, but its own traffic must not return to the session.
		s := c.start(t, `{
			"chain": [{"type": "dummy", "dns": ["`+public4+`"]}], "force_slirp": true,
			"bridge": {"routes": ["0.0.0.0/0", "::/0"], "reserved_bypass": false}
		}`)
		s.useTunnel(t)
		c.expectSeenAs(t, public4, tunnel.IPv4)
		c.expectSeenAs(t, public6, tunnel.IPv6)
	})
	run("dhcp", func(t *testing.T) {
		start(t, `"name": "vpn", "dhcp": true`)
		m := newMachine(t)
		c.attach(t, "vpn", m)
		if dns := m.configure(t); dns != public4 {
			t.Errorf("the DHCP server announces the DNS server %q", dns)
		}
		m.expectSeenAs(t, public4, tunnel.IPv4)
		m.waitForIPv6(t)
		m.expectSeenAs(t, public6, tunnel.IPv6)
		c.expectSeenAs(t, public4, client.IPv4)
	})
	run("eth_bridge", func(t *testing.T) {
		m := newMachine(t)
		addTap(t, c.host, m)
		start(t, `"dhcp": true, "eth_bridge": {"name": "switch", "devices": ["tap0"]}`)
		c.shell(t, "ip link show type bridge | grep -q ' switch: '; ip link show master switch | grep -q ' tap0@'; ip link show master switch | grep -q ' pallium1@'")
		m.configure(t)
		m.expectSeenAs(t, public4, tunnel.IPv4)
	})
	run("eth_bridge_name", func(t *testing.T) {
		m := newMachine(t)
		addTap(t, c.host, m)
		start(t, `"eth_bridge": {"devices": ["tap0"]}`)
		c.shell(t, "ip link show type bridge | grep -q ' pallium-br0: '")
	})

	t.Run("errors", func(t *testing.T) {
		for network, want := range map[string]string{
			`{"bridge": {"name": "eth0"}}`:                         `cannot create the bridge: there is already a network interface with the name "eth0"`,
			`{"bridge": {"eth_bridge": {"devices": ["missing"]}}}`: `cannot create the bridge: there is no network interface with the name "missing"`,
			`{"outbound_interface": "missing"}`: `cannot set up hop 0 (dummy): cannot connect the first namespace with the host: there is ` +
				`no network interface with the name "missing"`,
		} {
			c.expectRestored(t)
			profile := newProfile(t, network)
			for _, args := range [][]string{{"run", profile}, {"exec", "--one-shot", profile, "true"}} {
				c.pallium(t, args...).expect(t, 1, "", "Error: "+want+"\n")
			}
			c.expectNoSession(t)
		}
	})

	t.Run("requires_root", func(t *testing.T) {
		c.asTester(t).pallium(t, "exec", `{"network": {"bridge": {}}}`, "true").expect(t, 1, "",
			"Error: invalid profile: network.bridge: requires root privileges\n")
	})

	// The next session cleans up after one that has been killed.
	run("restore", func(t *testing.T) {
		m := newMachine(t)
		addTap(t, c.host, m)
		before := c.networkState(t)
		s := start(t, `"routes": ["0.0.0.0/0", "::/0"], "eth_bridge": {"devices": ["tap0"]}`)
		c.expectSeenAs(t, public4, tunnel.IPv4)
		kill(t, s.state(t).PID, syscall.SIGKILL)
		if status := s.wait(); status != 1 {
			t.Errorf("got the status %d after the end of the supervisor", status)
		}
		c.waitForRemoval(t, "pallium0")
		c.waitForRemoval(t, "pallium1")
		if difference := compareLines(before, c.networkState(t)); !strings.Contains(difference, "pallium-br0") {
			t.Errorf("the session has cleaned up although it was killed:\n%s", difference)
		}
		c.pallium(t, "exec", "{}", "true").expect(t, 0, "", "")
		c.expectState(t, before)
	})
}

// expectNoSession checks that the user has no session, not even its files.
func (c palliumClient) expectNoSession(t *testing.T) {
	t.Helper()
	if paths, err := filepath.Glob(filepath.Join(c.sessions(t), "profile_*")); err != nil || len(paths) > 0 {
		t.Errorf("these files remain: %v (%v)", paths, err)
	}
}

// TestDebugCapture records the packets of a session.
func TestDebugCapture(t *testing.T) {
	newPalliumClient(t, services.SOCKS).forEachUser(t, testDebugCapture)
}

func testDebugCapture(t *testing.T, c palliumClient) {
	c.expectRestored(t)
	// The files say whether they contain the request to the web server.
	network, files := `{"chain": [{"type": "dummy"}, {"type": "dummy"}]}`, map[string]bool{
		"0-previous.pcap": true, "0-next.pcap": true, "1-previous.pcap": true,
	}
	tunnel, tunnelFiles := chainOf(socksHop(c.lab, c.lab.SOCKS.IPv4)).String(), map[string]bool{
		"0-previous.pcap": false, "0-tun0.pcap": true, "0-next.pcap": true, "1-previous.pcap": true,
	}
	if c.account == nil { // Without root privileges, nothing changes on the host, so there are no further interfaces.
		network = `{"chain": [{"type": "dummy"}, {"type": "dummy"}], "bridge": {"name": "vpn"}}`
		files["1-bridge.pcap"], files["host-vpn.pcap"], files["host-pallium0.pcap"] = false, false, true
		tunnelFiles["host-pallium0.pcap"] = false
	}
	c.testCapture(t, network, c.lab.Client.IPv4, files)
	c.testCapture(t, tunnel, c.lab.SOCKS.IPv4, tunnelFiles)
}

// testCapture records a request to a web server, which sees the given address. The files say whether they contain it.
func (c palliumClient) testCapture(t *testing.T, network string, visitor netip.Addr, files map[string]bool) {
	t.Helper()
	const directory = "packets" // in the working directory of the user
	profile, workdir := filepath.Join(sharedDir(t), "profile.json"), c.ownDir(t)
	command, err := json.Marshal([]string{"curl", "-sS", "--max-time", "20", "-w", "\n", "http://" + public4})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, profile, fmt.Sprintf(`{"network": %s, "run": {"command": %s}}`, network, command))
	console := c.command("debug", "--pyshell")
	console.Dir = workdir
	got := runCommand(t, console, "capture "+profile+" "+directory+"\n")
	got.expect(t, 0, visitor.String()+"\nThe command has ended with the exit status 0. The packets are in "+directory+".\n", "")

	entries, err := os.ReadDir(filepath.Join(workdir, directory))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if want := slices.Sorted(maps.Keys(files)); !slices.Equal(names, want) {
		t.Errorf("got the files %q, want %q", names, want)
	}
	for _, name := range names {
		packets, err := exec.Command("tcpdump", "-n", "-r", filepath.Join(workdir, directory, name), "tcp port 80 and host "+public4).Output()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The last packets end the connection.
		complete := strings.Contains(string(packets), "Flags [S]") && strings.Contains(string(packets), "HTTP/1.1 200 OK") && strings.Contains(string(packets), "Flags [F.]")
		if complete != files[name] || !complete && len(packets) > 0 {
			t.Errorf("%s contains these packets of the connection:\n%s", name, packets)
		}
		info, err := os.Stat(filepath.Join(workdir, directory, name))
		if err != nil || info.Mode() != 0o600 {
			t.Errorf("got the file %v (%v)", info, err)
		}
	}
}
