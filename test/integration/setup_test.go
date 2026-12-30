package integration

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/dhcp"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/test/services"
)

// Addresses of the web server in a lab. The first two are public ones, the others belong to networks that are reserved
// for documentation.
const (
	public4   = "1.1.1.1"
	public6   = "2606:4700:4700::1111"
	reserved4 = "192.0.2.80"
	reserved6 = "2001:db8:192::80"
)

// TestNetworkSetup checks what a session changes on the host, and what it restores.
func TestNetworkSetup(t *testing.T) {
	lab := services.Start(t, services.WireGuard)
	client, directory := clientOf(lab), runtimeDirectory(t)
	run := func(name string, test func(*testing.T, *services.Lab, host, chainConfig)) {
		t.Run(name, func(t *testing.T) {
			client.expectRestored(t)
			test(t, lab, client, chainConfig{Directory: directory, Versions: bothVersions})
		})
	}
	run("links", testLinks)
	run("forwarding", testForwarding)
	run("output_filter", testOutputFilter)
	run("ipv6_addresses", testIPv6Addresses)
	run("kill_switch", testKillSwitch)
	run("killed_session", testKilledSession)
	run("delayed_removal", testDelayedRemoval)
}

// testLinks compares interfaces, addresses, routes and rules with the expected ones.
func testLinks(t *testing.T, lab *services.Lab, client host, config chainConfig) {
	c, _ := startChain(t, client, config)
	const interfaces = `ip -brief address show scope global | grep -v ^eth0 | sed -E 's/@if[0-9]+//; s/ nodad//g'`
	const routes = `ip -4 route; ip -6 route | grep -v ^fe80; ip -4 rule; ip -6 rule`
	const rules = `nft list ruleset | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'`
	for _, test := range []struct {
		name   string
		host   host
		script string
		want   string
	}{
		{"interfaces of the host", client, interfaces, `
pallium0 UP 10.112.108.1/28 fd70:616c:6c69::1/64`},
		{"interfaces of the first set", inSet(c.sets[0]), interfaces, `
first UP 10.112.108.2/28 fd70:616c:6c69::2/64
next UP 10.112.108.17/28 fd70:616c:6c69:1::1/64`},
		{"interfaces of the second set", inSet(c.sets[1]), interfaces, `
previous UP 10.112.108.18/28 fd70:616c:6c69:1::2/64`},
		{"routes of the first set", inSet(c.sets[0]), routes, `
default via 10.112.108.1 dev first proto 112
10.112.108.0/28 dev first proto kernel scope link src 10.112.108.2
10.112.108.16/28 dev next proto kernel scope link src 10.112.108.17
fd70:616c:6c69::/64 dev first proto kernel metric 256 pref medium
fd70:616c:6c69:1::/64 dev next proto kernel metric 256 pref medium
default via fd70:616c:6c69::1 dev first proto 112 metric 1024 pref medium
0: from all lookup local
32766: from all lookup main
32767: from all lookup default
0: from all lookup local
32766: from all lookup main`},
		{"rules of the host", client, rules, `
table inet pallium-pallium0 {
	chain arrival {
		type filter hook prerouting priority raw; policy accept;
		iifname "pallium0" ip daddr 127.0.0.0/8 drop
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		oifname "pallium0" ct state established,related accept
		iifname "pallium0" ip saddr 10.112.108.0/28 accept
		iifname "pallium0" ip6 saddr fd70:616c:6c69::/64 accept
		iifname "pallium0" drop
		oifname "pallium0" drop
	}

	chain output {
		type filter hook output priority filter; policy accept;
		oifname "pallium0" ct state established,related,untracked accept
		oifname "pallium0" drop
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.112.108.0/28 masquerade
		ip6 saddr fd70:616c:6c69::/64 masquerade
	}
}
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		jump pallium.pallium0
	}

	chain pallium.pallium0 {
		iifname "pallium0" counter accept
		oifname "pallium0" counter accept
	}
}
table ip6 filter {
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		jump pallium.pallium0
	}

	chain pallium.pallium0 {
		iifname "pallium0" counter accept
		oifname "pallium0" counter accept
	}
}`},
		{"rules of the first set", inSet(c.sets[0]), rules, `
table inet pallium-next {
	chain arrival {
		type filter hook prerouting priority raw; policy accept;
		iifname "next" ip daddr 127.0.0.0/8 drop
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		oifname "next" ct state established,related accept
		iifname "next" ip saddr 10.112.108.16/28 accept
		iifname "next" ip6 saddr fd70:616c:6c69:1::/64 accept
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.112.108.16/28 masquerade
		ip6 saddr fd70:616c:6c69:1::/64 masquerade
	}
}`},
		{"rules of the second set", inSet(c.sets[1]), rules, ""},
	} {
		got := test.host.shell(t, "{ "+test.script+"\n} | sed -E 's/([^[:blank:]])[[:blank:]]+/\\1 /g; s/ $//'")
		if difference := compareLines(strings.TrimSpace(test.want), got); difference != "" {
			t.Errorf("the %s differ:\n%s", test.name, difference)
		}
	}
	// The traffic passes both links, and leaves the host with its own address.
	last := inSet(c.sets[1])
	last.expectSeenAs(t, public4, lab.Client.IPv4)
	last.expectSeenAs(t, public6, lab.Client.IPv6)
}

// testForwarding checks that the host forwards packets for the session, but not for anybody else.
func testForwarding(t *testing.T, lab *services.Lab, client host, config chainConfig) {
	// A computer in another network of the host tries to use it as its gateway. For its packets, the web server has a way
	// back.
	neighbor := newHost(t)
	cable(t, client, "neighbor", neighbor, "eth0")
	t.Cleanup(func() { client.shell(t, "ip link delete neighbor") })
	client.shell(t, `echo 0 > /proc/sys/net/ipv6/conf/neighbor/accept_dad
		ip address add 10.1.0.1/24 dev neighbor; ip address add fd01::1/64 dev neighbor
		ip link set neighbor up
		nft 'add table inet test; add chain inet test postrouting { type nat hook postrouting priority 100; }
			add rule inet test postrouting ip saddr 10.1.0.0/24 masquerade
			add rule inet test postrouting ip6 saddr fd01::/64 masquerade'`)
	t.Cleanup(func() { client.shell(t, "nft delete table inet test") })
	neighbor.shell(t, `echo 0 > /proc/sys/net/ipv6/conf/eth0/accept_dad
		ip address add 10.1.0.2/24 dev eth0; ip address add fd01::2/64 dev eth0; ip link set eth0 up
		ip route add default via 10.1.0.1; ip -6 route add default via fd01::1`)
	client.waitForLink(t, "neighbor")
	const parameters = "cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding"
	expect := func(t *testing.T, want string) {
		t.Helper()
		if got := client.shell(t, parameters); got != want {
			t.Errorf("got the parameters %q, want %q", got, want)
		}
	}
	const off, on = "0\n0", "1\n1"

	t.Run("sessions", func(t *testing.T) {
		client.expectRestored(t)
		expect(t, off)
		c, endFirst := startChain(t, client, config)
		expect(t, on)
		neighbor.expectUnreachable(t, public4+":80")
		neighbor.expectUnreachable(t, "["+public6+"]:80")

		// The second session does not disturb the first one, and none of them keeps the other one from working after its end.
		between := client.networkState(t)
		c2, endSecond := startChain(t, client, config)
		for _, c := range []*chain{c, c2} {
			inSet(c.sets[1]).expectSeenAs(t, public4, lab.Client.IPv4)
			inSet(c.sets[1]).expectSeenAs(t, public6, lab.Client.IPv6)
		}
		if got := c2.first.Outer.Name + " " + c2.first.Networks[0].String(); got != "pallium1 10.112.108.16/28" {
			t.Errorf("the second session uses %s", got)
		}
		endSecond()
		client.expectState(t, between)
		// A session in another network namespace does not count, although it uses the same directory.
		other := newHost(t)
		before := other.networkState(t)
		_, endOther := startChain(t, other, config)
		endOther()
		other.expectState(t, before)
		client.expectState(t, between)
		c3, _ := startChain(t, client, config)
		endFirst()
		expect(t, on)
		inSet(c3.sets[1]).expectSeenAs(t, public4, lab.Client.IPv4)
	})
	expect(t, off)

	t.Run("already enabled", func(t *testing.T) {
		client.expectRestored(t)
		client.shell(t, "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
		t.Cleanup(func() { client.shell(t, "sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0") })
		client.expectRestored(t)
		c, _ := startChain(t, client, config)
		inSet(c.sets[1]).expectSeenAs(t, public4, lab.Client.IPv4)
		// The host is a router, and remains one.
		neighbor.expectSeenAs(t, public4, lab.Client.IPv4)
		neighbor.expectSeenAs(t, public6, lab.Client.IPv6)
	})
}

// testOutputFilter checks that programs of the host cannot use the services of a hop.
func testOutputFilter(t *testing.T, lab *services.Lab, client host, config chainConfig) {
	c, _ := startChain(t, client, config)
	first := inSet(c.sets[0])
	first.listen(t, 9050)
	for _, address := range []string{network.InnerAddress(c.first.Networks[0]).String(), network.InnerAddress(c.first.Networks[1]).String()} {
		address := netip.AddrPortFrom(netip.MustParseAddr(address), 9050).String()
		client.expectUnreachable(t, address)
		// The service works, and the next set can use it.
		conn, err := inSet(c.sets[1]).connect(netip.MustParseAddrPort(address), connectTimeout)
		if err != nil {
			t.Errorf("the next set cannot reach the service: %v", err)
			continue
		}
		conn.Close()
	}
}

// testIPv6Addresses checks that all addresses work immediately, and that nobody can change the routes with router
// advertisements.
func testIPv6Addresses(t *testing.T, lab *services.Lab, client host, config chainConfig) {
	c, end := startChain(t, client, config)
	for _, h := range []host{client, inSet(c.sets[0]), inSet(c.sets[1])} {
		out := h.shell(t, `ip -oneline -6 address show to fd70:616c:6c69::/48
			ip -oneline -6 address show tentative
			for name in pallium0 first next previous; do
				grep -s . /proc/sys/net/ipv6/conf/$name/accept_ra /proc/sys/net/ipv6/conf/$name/accept_dad || true
			done`)
		if !strings.Contains(out, "nodad") || strings.Contains(out, "tentative") {
			t.Errorf("not all addresses can be used:\n%s", out)
		}
		for line := range strings.Lines(out) {
			if strings.HasPrefix(line, "/proc") && !strings.HasSuffix(strings.TrimSpace(line), ":0") {
				t.Errorf("wrong parameter %s", line)
			}
		}
	}
	end()

	// Without IPv6, the interfaces do not have link-local addresses either.
	config.Versions = []network.Version{network.IPv4}
	c, _ = startChain(t, client, config)
	for _, h := range []host{client, inSet(c.sets[0]), inSet(c.sets[1])} {
		if out := h.shell(t, "ip -oneline -6 address show | grep -vE ': (lo|eth0) ' || true"); out != "" {
			t.Errorf("an interface has an IPv6 address:\n%s", out)
		}
	}
	inSet(c.sets[1]).expectSeenAs(t, public4, lab.Client.IPv4)
}

// testKillSwitch checks that the traffic of the session never leaves the host without the tunnel.
func testKillSwitch(t *testing.T, lab *services.Lab, client host, config chainConfig) {
	config.Tunnel = tunnelThrough(lab)
	c, _ := startChain(t, client, config)
	first, second := inSet(c.sets[0]), inSet(c.sets[1])
	second.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	second.expectSeenAs(t, public6, lab.WireGuard.IPv6)

	first.shell(t, "ip link delete "+tunnelName)
	if err := c.first.AddRoutes(defaultRoutes(bothVersions)...); err != nil {
		t.Fatal(err)
	}
	second.expectUnreachable(t, public4+":80")
	second.expectUnreachable(t, "["+public6+"]:80")
	first.expectSeenAs(t, public4, lab.Client.IPv4) // The host would forward the traffic.
}

// testKilledSession checks that the next session restores what a killed one has left behind.
func testKilledSession(t *testing.T, lab *services.Lab, client host, config chainConfig) {
	before := client.networkState(t)
	process := startChainProcess(t, lab, config)
	during := client.networkState(t)
	process.kill(t)
	client.waitForRemoval(t, "pallium0")
	if difference := compareLines(before, client.networkState(t)); !strings.Contains(difference, "policy drop") {
		t.Errorf("the session has cleaned up although it was killed:\n%s", difference)
	}
	// The next session uses the same name, address and rules.
	_, end := startChain(t, client, config)
	if difference := compareLines(withoutIdentity(during), withoutIdentity(client.networkState(t))); difference != "" {
		t.Errorf("the next session differs:\n%s", difference)
	}
	end()
	client.expectState(t, before)
}

// testDelayedRemoval checks that other sessions consider that the namespaces of a killed one can still exist for a
// moment, because the kernel removes them in the background.
func testDelayedRemoval(t *testing.T, lab *services.Lab, client host, config chainConfig) {
	kill := func(process chainProcess) {
		// An open file keeps the namespace, and thus the interface on the host.
		namespace, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", process.first))
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(time.Second, func() { namespace.Close() })
		process.kill(t)
	}

	before := client.networkState(t)
	process := startChainProcess(t, lab, config)
	_, end := startChain(t, client, config)
	kill(process)
	end()
	client.expectState(t, before)

	kill(startChainProcess(t, lab, config))
	c, _ := startChain(t, client, config)
	if name := c.first.Outer.Name; name != "pallium0" {
		t.Errorf("the next session uses the interface %s, although the first one is available again", name)
	}
	inSet(c.sets[1]).expectSeenAs(t, public4, lab.Client.IPv4)
}

// withoutIdentity removes what differs between two interfaces with the same name from the state of a network: random
// addresses, and their effect on the order of the IPv6 routes, which the kernel sorts by address.
func withoutIdentity(state string) string {
	for _, pattern := range []string{
		`([0-9a-f]{2}:){5}[0-9a-f]{2}`, `(link-netnsid |@if|link: |address: )[0-9]+`, `fe80::[0-9a-f:]+`, `ff02::1:ff[0-9a-f:]+`,
	} {
		state = regexp.MustCompile(pattern).ReplaceAllString(state, "…")
	}
	var routes, others []string
	for _, line := range strings.Split(state, "\n") {
		if strings.HasPrefix(line, "IPv6: ") {
			routes = append(routes, line)
		} else {
			others = append(others, line)
		}
	}
	slices.Sort(routes)
	return strings.Join(append(others, routes...), "\n")
}

// uplink connects a host with an internet of its own, in which a web server has the public addresses. The host gets the
// second address of the networks, and the default routes have the given metric.
func uplink(t *testing.T, h host, name string, metric int, network4, network6 string) (internet host) {
	t.Helper()
	internet = newHost(t)
	cable(t, h, name, internet, "eth0")
	addresses := func(number int) string {
		return fmt.Sprintf("ip address add %s%d/24 dev $name; ip address add %s%d/64 dev $name nodad\n", network4, number, network6, number)
	}
	const activate = `echo 0 > /proc/sys/net/ipv6/conf/$name/accept_dad; ip link set $name up
		`
	internet.shell(t, "name=eth0; "+activate+addresses(1)+"ip address add "+public4+" dev lo; ip address add "+public6+" dev lo")
	internet.serveAddresses(t)
	h.shell(t, "name="+name+"; "+activate+addresses(2)+fmt.Sprintf(`ip -4 route add default via %s1 metric %d
		ip -6 route add default via %s1 metric %d`, network4, metric, network6, metric))
	h.waitForLink(t, name)
	return internet
}

// TestHostConfigurations starts sessions on hosts with unusual configurations of the network.
func TestHostConfigurations(t *testing.T) {
	const network4, network6 = "203.0.113.", "2001:db8:203::"
	address4, address6 := netip.MustParseAddr(network4+"2"), netip.MustParseAddr(network6+"2")
	run := func(name string, test func(*testing.T, host, chainConfig)) {
		t.Run(name, func(t *testing.T) {
			config := chainConfig{Directory: runtimeDirectory(t), Versions: bothVersions}
			h := newHost(t)
			test(t, h, config)
		})
	}

	run("firewall", func(t *testing.T, h host, config chainConfig) {
		uplink(t, h, "eth0", 100, network4, network6)
		// Docker, for example, sets this policy. Other firewalls end with a rule that rejects everything.
		h.shell(t, `iptables -P FORWARD DROP; iptables -N DOCKER-USER; iptables -A FORWARD -j DOCKER-USER
			iptables -A FORWARD -i docker0 -m conntrack --ctstate ESTABLISHED -j ACCEPT
			ip6tables -A FORWARD -j REJECT`)
		h.expectRestored(t)
		c, _ := startChain(t, h, config)
		inSet(c.sets[1]).expectSeenAs(t, public4, address4)
		inSet(c.sets[1]).expectSeenAs(t, public6, address6)
		// The program iptables understands the rules of pallium and can still be used.
		out := h.shell(t, `iptables -S; iptables -I FORWARD -j ACCEPT; iptables -D FORWARD 1`)
		if want := `-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER-USER
-N pallium.pallium0
-A FORWARD -j pallium.pallium0
-A FORWARD -j DOCKER-USER
-A FORWARD -i docker0 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A pallium.pallium0 -i pallium0 -j ACCEPT
-A pallium.pallium0 -o pallium0 -j ACCEPT`; out != want {
			t.Errorf("iptables displays\n%s\ninstead of\n%s", out, want)
		}
	})

	run("empty_table", func(t *testing.T, h host, config chainConfig) {
		// The tables of iptables exist, but not the chain that pallium needs.
		h.shell(t, "nft add table ip filter; nft add table ip6 filter")
		h.expectRestored(t)
		startChain(t, h, config)
	})

	run("other_program", func(t *testing.T, h host, config chainConfig) {
		uplink(t, h, "eth0", 100, network4, network6)
		_, end := startChain(t, h, config)
		// If another program has started to use the forwarding in the meantime, it still needs it after the session.
		h.shell(t, "iptables -A FORWARD -i docker0 -j ACCEPT")
		end()
		out := h.shell(t, "sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding; iptables -S; nft list tables")
		if want := `1
0
-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-A FORWARD -i docker0 -j ACCEPT
table ip filter`; out != want {
			t.Errorf("got\n%s\ninstead of\n%s", out, want)
		}
	})

	run("other_directory", func(t *testing.T, h host, config chainConfig) {
		// The sessions do not know each other, for example because one of them runs in a container with the network of the
		// host. The end of the first one must not keep the second one from working.
		uplink(t, h, "eth0", 100, network4, network6)
		h.expectRestored(t)
		other := config
		other.Directory = runtimeDirectory(t)
		_, endFirst := startChain(t, h, config)
		second, endSecond := startChain(t, h, other)
		endFirst()
		inSet(second.sets[1]).expectSeenAs(t, public4, address4)
		inSet(second.sets[1]).expectSeenAs(t, public6, address6)
		endSecond()
		// The next session with the first directory restores the original state.
		startChain(t, h, config)
	})

	run("router_advertisements", func(t *testing.T, h host, config chainConfig) {
		// A computer that has got its address and default route from a router would lose them as a router itself.
		set := createSet(t, netns.Config{})
		router := inSet(set)
		cable(t, h, "eth0", router, "eth0")
		router.shell(t, `echo 0 > /proc/sys/net/ipv6/conf/eth0/accept_dad; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
			ip address add 2a00:5::1/64 dev eth0; ip link set eth0 up; ip address add `+public6+` dev lo`)
		router.serveAddresses(t)
		h.shell(t, "echo 0 > /proc/sys/net/ipv6/conf/eth0/accept_dad; ip link set eth0 up")
		h.waitForLink(t, "eth0")
		cleanup := &sysutil.Cleanup{}
		t.Cleanup(func() { cleanup.Run() })
		err := dhcp.Start(dhcp.Config{Link: network.Link{
			Outer: network.End{Space: set, Name: "eth0"}, Networks: prefixes("2a00:5::/64"),
		}}, cleanup)
		if err != nil {
			t.Fatal(err)
		}
		// The interface must not behave like that of a router either.
		const show = `ip -oneline -6 address show dev eth0 scope global | cut -d / -f 1 | sed 's/.* //'
			ip -6 route show default proto ra | cut -d ' ' -f 1-5
			sysctl net.ipv6.conf.eth0.forwarding net.ipv6.conf.eth0.accept_ra`
		var before string
		eventually(t, func() error {
			before = h.shell(t, show)
			if !strings.HasPrefix(before, "2a00:5::") || !strings.Contains(before, "default via fe80::") {
				return fmt.Errorf("the host has not got an address and a route:\n%s", before)
			}
			return nil
		})
		h.expectRestored(t)
		c, _ := startChain(t, h, config)
		if during := h.shell(t, show); during != before {
			t.Errorf("the host has got\n%s\ninstead of\n%s", during, before)
		}
		inSet(c.sets[1]).expectSeenAs(t, public6, netip.MustParseAddr(strings.Fields(before)[0]))
	})

	run("receive_offload", func(t *testing.T, h host, config chainConfig) {
		// The kernel switches large receive offload off when it starts to forward packets, but not on again.
		h.shell(t, "ip link add bond0 type bond; ip link set bond0 up; ethtool -K bond0 lro on")
		const show = "ethtool -k bond0 | grep ^large-receive-offload"
		if out := h.shell(t, show); out != "large-receive-offload: on" {
			t.Fatal(out)
		}
		h.expectRestored(t)
		_, end := startChain(t, h, config)
		if out := h.shell(t, show); out != "large-receive-offload: off" {
			t.Error(out)
		}
		end()
		config.Bridge = &bridgeConfig{Ethernet: &network.EthernetBridge{Devices: []string{"bond0"}}}
		startChain(t, h, config)
	})

	run("outbound_interface", func(t *testing.T, h host, config chainConfig) {
		// With this value, the kernel discards packets that arrive on another interface than it would use itself.
		h.shell(t, "sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1")
		uplink(t, h, "eth0", 100, network4, network6)
		uplink(t, h, "eth1", 200, "198.51.100.", "2001:db8:198::")
		second4, second6 := netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("2001:db8:198::2")
		h.expectRestored(t)
		c, end := startChain(t, h, config)
		inSet(c.sets[1]).expectSeenAs(t, public4, address4)
		inSet(c.sets[1]).expectSeenAs(t, public6, address6)
		end()

		config.OutboundInterface = "eth1"
		c, _ = startChain(t, h, config)
		last := inSet(c.sets[1])
		last.expectSeenAs(t, public4, second4)
		last.expectSeenAs(t, public6, second6)
		h.expectSeenAs(t, public4, address4)
		h.expectSeenAs(t, public6, address6)
		// The traffic does not use another interface if the second one does not work.
		h.shell(t, "ip link set eth1 down")
		last.expectUnreachable(t, public4+":80")
		last.expectUnreachable(t, "["+public6+"]:80")
		h.shell(t, `ip link set eth1 up; ip address add 2001:db8:198::2/64 dev eth1 nodad
			ip -4 route add default via 198.51.100.1 metric 200; ip -6 route add default via 2001:db8:198::1 metric 200`)
		h.waitForLink(t, "eth1")
	})
}

// linkSets connects two sets with a link, which the inner one uses for all traffic.
func linkSets(t *testing.T, outer, inner *netns.Namespace, networks ...string) network.Link {
	t.Helper()
	link := network.Link{
		Outer: network.End{Space: outer, Name: "next"}, Inner: network.End{Space: inner, Name: "previous"},
		Networks: prefixes(networks...),
	}
	if err := network.Connect(link, network.Filter{}); err != nil {
		t.Fatal(err)
	}
	if err := link.AddRoutes(defaultRoutes(bothVersions)...); err != nil {
		t.Fatal(err)
	}
	return link
}

// TestConnect connects sets with each other. This is also possible without root privileges on the host.
func TestConnect(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	first, second := createSet(t, netns.Config{}), createSet(t, netns.Config{})
	uplink(t, inSet(first), "eth0", 100, "203.0.113.", "2001:db8:203::")
	link := linkSets(t, first, second, "10.112.108.0/28", "fd70:616c:6c69::/64")
	last := inSet(second)
	last.expectSeenAs(t, public4, netip.MustParseAddr("203.0.113.2"))
	last.expectSeenAs(t, public6, netip.MustParseAddr("2001:db8:203::2"))
	last.shell(t, "ping -c 1 -W 20 "+public4+"; ping -c 1 -W 20 "+public6)

	// The names are in use now.
	for _, test := range []struct{ outer, inner, want string }{
		{"next", "other", `there is already a network interface with the name "next"`},
		{"other", "previous", `there is already a network interface with the name "previous"`},
	} {
		link := link
		link.Outer.Name, link.Inner.Name = test.outer, test.inner
		if err := network.Connect(link, network.Filter{}); err == nil || err.Error() != test.want {
			t.Errorf("got the error %v, want %s", err, test.want)
		}
	}
}

// TestKeepRoutes checks which packets still use a link after a program, such as a VPN client, has added other routes.
func TestKeepRoutes(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	first, second, third := createSet(t, netns.Config{}), createSet(t, netns.Config{}), createSet(t, netns.Config{})
	middle, last := inSet(second), inSet(third)
	// With this value, the kernel discards packets that arrive on another interface than it would use for an answer.
	middle.shell(t, "sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1")
	internet := uplink(t, inSet(first), "eth0", 100, "203.0.113.", "2001:db8:203::")
	link := linkSets(t, first, second, "10.112.108.0/28", "fd70:616c:6c69::/64")

	const server4, server6, later4, later6 = "192.0.2.1", "2001:db8:192::1", "192.0.2.2", "2001:db8:192::2"
	routes, err := link.KeepRoutes(netip.MustParseAddr(server4), netip.MustParseAddr(server6))
	if err != nil {
		t.Fatal(err)
	}
	vpn := uplink(t, middle, "vpn", 100, "198.51.100.", "2001:db8:198::")
	middle.shell(t, `ip -4 route add 0.0.0.0/1 via 198.51.100.1; ip -4 route add 128.0.0.0/1 via 198.51.100.1
		ip -6 route add 2000::/3 via 2001:db8:198::1`)
	for range 2 { // The second time, there is nothing left to do.
		if err := routes.Add(netip.MustParseAddr(later4), netip.MustParseAddr(later6), netip.MustParseAddr(server4)); err != nil {
			t.Fatal(err)
		}
	}
	if rules := middle.shell(t, "ip rule; ip -6 rule"); strings.Count(rules, later4) != 1 || strings.Count(rules, server4) != 1 {
		t.Errorf("there are the rules %q", rules)
	}
	// Both ways lead to servers with the same addresses. The address that they see tells which one a packet has taken.
	for _, h := range []host{internet, vpn} {
		for _, address := range []string{server4, server6, later4, later6} {
			h.shell(t, "ip address add "+address+" dev lo")
		}
	}
	linkSets(t, second, third, "10.112.108.16/28", "fd70:616c:6c69:1::/64")

	const link4, link6, vpn4, vpn6 = "203.0.113.2", "2001:db8:203::2", "198.51.100.2", "2001:db8:198::2"
	for _, test := range []struct {
		name             string
		from             host
		server4, server6 string
		want4, want6     string
		options          []option
	}{
		{"marked", middle, public4, public6, link4, link6, []option{withMark(network.BypassMark)}},
		{"server", middle, server4, server6, link4, link6, nil},
		{"later_server", middle, later4, later6, link4, link6, nil},
		{"others", middle, public4, public6, vpn4, vpn6, nil},
		{"forwarded_to_server", last, server4, server6, vpn4, vpn6, nil},
		{"forwarded_to_later_server", last, later4, later6, vpn4, vpn6, nil},
		{"forwarded", last, public4, public6, vpn4, vpn6, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.from.expectSeenAs(t, test.server4, netip.MustParseAddr(test.want4), test.options...)
			test.from.expectSeenAs(t, test.server6, netip.MustParseAddr(test.want6), test.options...)
		})
	}
}

// TestHasDefaultRoute looks for routes to the internet on hosts with different configurations.
func TestHasDefaultRoute(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	expect := func(t *testing.T, h host, name string, want4, want6 bool) {
		t.Helper()
		for version, want := range map[network.Version]bool{network.IPv4: want4, network.IPv6: want6} {
			var got bool
			err := h.Do(func() (err error) {
				got, err = network.HasDefaultRoute(version, name)
				return err
			})
			if err != nil || got != want {
				t.Errorf("IPv%d and the interface %q: got %t (%v), want %t", version, name, got, err, want)
			}
		}
	}
	run := func(name string, test func(*testing.T, host)) {
		t.Run(name, func(t *testing.T) { test(t, newHost(t)) })
	}

	run("without_network", func(t *testing.T, h host) { expect(t, h, "", false, false) })
	run("interfaces", func(t *testing.T, h host) {
		uplink(t, h, "eth0", 100, "203.0.113.", "2001:db8:203::")
		expect(t, h, "", true, true)
		uplink(t, h, "eth1", 200, "198.51.100.", "2001:db8:198::")
		expect(t, h, "eth0", true, true)
		expect(t, h, "eth1", true, true)
		h.shell(t, "ip -6 route delete default dev eth1")
		expect(t, h, "", true, true)
		expect(t, h, "eth1", true, false)
		if err := h.Do(func() error { _, err := network.HasDefaultRoute(network.IPv4, "missing"); return err }); err == nil {
			t.Error("there is no error for an interface that does not exist")
		}
		h.shell(t, "ip -6 route delete default; ip -4 route delete default; ip -4 route delete default")
		expect(t, h, "", false, false) // The networks of the interfaces are still available.
	})
	run("rejected", func(t *testing.T, h host) {
		// Some systems and VPNs reject the packets of an IP version in this way.
		uplink(t, h, "eth0", 100, "203.0.113.", "2001:db8:203::")
		h.shell(t, "ip -4 route add blackhole default metric 1; ip -6 route add unreachable default metric 1")
		expect(t, h, "", false, false)
		// The system can also keep all packets for itself.
		h.shell(t, `for version in 4 6; do
				ip -$version route delete default metric 1
				ip -$version route add local default dev lo metric 1
			done`)
		expect(t, h, "", false, false)
		h.shell(t, "ip -4 route delete local default; ip -6 route delete local default")
		expect(t, h, "", true, true)
	})
	run("policy_routing", func(t *testing.T, h host) {
		// The main table of a VPN client does not necessarily contain its routes.
		uplink(t, h, "eth0", 100, "203.0.113.", "2001:db8:203::")
		h.shell(t, `for version in 4 6; do
				ip -$version route delete default
				ip -$version route add default dev eth0 table 100
				ip -$version rule add pref 10 lookup 100
			done`)
		expect(t, h, "", true, true)
		// A pair of more specific routes is usual as well. It covers everything, but leaves the original route alone.
		h.shell(t, `ip -4 rule delete pref 10; ip -6 rule delete pref 10
			ip -4 route add 0.0.0.0/1 dev eth0; ip -4 route add 128.0.0.0/1 dev eth0
			ip -6 route add ::/1 dev eth0; ip -6 route add 8000::/1 dev eth0`)
		expect(t, h, "", true, true)
	})
}
