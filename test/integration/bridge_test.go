package integration

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/test/services"
	"github.com/blechschmidt/pallium/test/vm/guard"
)

// TestBridge checks the bridge, through which programs of the host and other computers use a session. The session
// contains a WireGuard tunnel, so the address that the web server sees shows which way a connection has taken.
//
// There are two hosts: the client of the lab, and the virtual machine itself, for which the client is the router.
func TestBridge(t *testing.T) {
	guard.RequireRebootTimer(t)
	lab := services.Start(t, services.WireGuard)
	client, directory := clientOf(lab), runtimeDirectory(t)
	useRouter(t, thisMachine, client)

	run := func(name string, h host, test func(*testing.T, *services.Lab, host, chainConfig)) {
		t.Run(name, func(t *testing.T) {
			h.expectRestored(t)
			test(t, lab, h, chainConfig{
				Directory: directory, Versions: bothVersions, Tunnel: tunnelThrough(lab),
				Bridge: &bridgeConfig{ReservedBypass: true},
			})
		})
	}
	// These tests change the routes of the virtual machine itself.
	run("route_all_ipv4", thisMachine, testRouteAllIPv4)
	run("route_all_ipv6", thisMachine, testRouteAllIPv6)
	run("policy_routing", thisMachine, testPolicyRouting)
	run("reserved_bypass", thisMachine, testReservedBypass)
	run("second_bridge", thisMachine, testSecondBridge)
	run("hardware_addresses", thisMachine, testHardwareAddresses)

	run("name", client, testBridgeName)
	run("generated_name", client, testGeneratedName)
	run("routes", client, testBridgeRoutes)
	run("forwarded_traffic", client, testForwardedTraffic)
	run("reverse_path", client, testReversePath)
	run("no_default_route", client, testNoDefaultRoute)
	run("dhcp", client, testBridgeDHCP)
	run("dhcp_dns", client, testBridgeDNS)
	run("eth_bridge", client, testEthernetBridge)
	run("eth_bridge_name", client, testEthernetBridgeName)
	run("errors", client, testBridgeErrors)
	run("requires_root", client, testBridgeRequiresRoot)
	run("restore", client, testBridgeRestore)
}

// Public addresses of the router, with which it connects to the host behind it as if it was somebody on the internet.
const (
	visitor4 = "9.9.9.9"
	visitor6 = "2620:fe::fe"
)

// useRouter makes a host use the internet through another one, which hides its addresses. The changes are undone at the
// end of the test.
func useRouter(t *testing.T, h, router host) {
	t.Helper()
	cable(t, h, "uplink", router, "downlink")
	router.shell(t, `echo 0 > /proc/sys/net/ipv6/conf/downlink/accept_dad
		ip address add 100.64.0.1/24 dev downlink; ip address add fd64::1/64 dev downlink; ip link set downlink up
		ip address add `+visitor4+` dev downlink; ip address add `+visitor6+` dev downlink
		sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
		nft 'add table inet router; add chain inet router postrouting { type nat hook postrouting priority 100; }
			add rule inet router postrouting ip saddr 100.64.0.0/24 masquerade
			add rule inet router postrouting ip6 saddr fd64::/64 masquerade'`)
	t.Cleanup(func() { h.shell(t, "ip link delete uplink") })
	h.shell(t, `echo 0 > /proc/sys/net/ipv6/conf/uplink/accept_dad
		ip address add 100.64.0.2/24 dev uplink; ip address add fd64::2/64 dev uplink; ip link set uplink up
		ip -4 route add default via 100.64.0.1; ip -6 route add default via fd64::1`)
	h.waitForLink(t, "uplink")
	router.waitForLink(t, "downlink")
}

func testRouteAllIPv4(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	testRouteAll(t, lab, h, config, "0.0.0.0/0", public4, "100.64.0.2", visitor4,
		func(a services.Addresses) netip.Addr { return a.IPv4 })
}

func testRouteAllIPv6(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	testRouteAll(t, lab, h, config, "::/0", public6, "fd64::2", visitor6,
		func(a services.Addresses) netip.Addr { return a.IPv6 })
}

// testRouteAll routes all traffic of the virtual machine through a session. The other parameters depend on the IP
// version: the route, and the addresses of the web server, of the virtual machine and of somebody who connects to it.
func testRouteAll(t *testing.T, lab *services.Lab, h host, config chainConfig, route, server, own, visitor string,
	version func(services.Addresses) netip.Addr,
) {
	h.expectSeenAs(t, server, version(lab.Client.Addresses))
	router := clientOf(lab)
	existing := openStreams(t, router, visitor, h, own)
	arrivals := router.countArrivals(t, openStreams(t, h, own, router, visitor).port, openDatagrams(t, h, own, router, visitor))
	eventually(t, func() error {
		if out := arrivals(); strings.Contains(out, "packets 0") {
			return fmt.Errorf("a server does not get anything:\n%s", out)
		}
		return nil
	})

	config.Bridge.Routes = prefixes(route)
	_, end := startChain(t, h, config)
	capture := lab.Capture(t)
	before := arrivals()
	h.expectSeenAs(t, server, version(lab.WireGuard.Addresses))

	// Large packets have to become smaller for the tunnel, in both directions.
	bracketed := server
	if strings.Contains(server, ":") {
		bracketed = "[" + server + "]"
	}
	out := h.shell(t, `
		head -c 300000 /dev/zero | curl -sSf --max-time 20 --data-binary @- http://`+bracketed+`/upload; echo
		curl -sSf --max-time 20 http://`+bracketed+`/download/300000 | wc -c
		ping -q -c 1 -W 20 `+server+` | grep -o '1 received'
		dig +short +tries=1 +timeout=20 @`+server+` resolver.test `+map[bool]string{false: "A", true: "AAAA"}[bracketed != server])
	if want := "300000\n300000\n1 received\n" + server; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
	queries := lab.DNS.Queries()
	if len(queries) == 0 || queries[len(queries)-1].Client.Addr() != version(lab.WireGuard.Addresses) {
		t.Errorf("the DNS server has not seen a query of the tunnel: %v", queries)
	}
	// Somebody in the local network sends a packet as if the web server had opened the next connection. As the kernel remembers it for a
	// while, repeated runs need another port.
	port := uint16(10000 + rand.IntN(20000))
	client := netip.AddrPortFrom(netip.MustParseAddr(own), port)
	forged := h.countArrivals(t, port, port)
	router.forge(t, "downlink", netip.AddrPortFrom(netip.MustParseAddr(server), 80), client)
	eventually(t, func() error {
		if !strings.Contains(forged(), "packets 1") {
			return errors.New("the forged packet has not arrived")
		}
		return nil
	})
	if got, err := h.seenAs(server, blockedTimeout, fromPort(int(port))); err == nil && got != version(lab.WireGuard.Addresses).String() {
		t.Errorf("a connection from the port of the forged packet has the address %s", got)
	}
	// The router has seen nothing but the tunnel. Programs that had connected to servers before the session cannot reach them any
	// more, whoever has sent the first packet since then.
	capture.CheckLeaks(t, lab.WireGuard.IPv4)
	if after := arrivals(); after != before {
		t.Errorf("connections from before the session do not use it. The servers have got\n%s\nand later\n%s", before, after)
	}

	// The computer can still be reached. This includes connections that are older than the session, and other computers in the local
	// network that do not know the hardware address.
	router.shell(t, "ip neighbor flush dev downlink")
	existing.expectAlive(t)
	openStreams(t, router, visitor, h, own).expectAlive(t)
	if err := connectToBeacon(); err != nil {
		t.Errorf("the local network does not work: %v", err)
	}
	end()
	h.expectSeenAs(t, server, version(lab.Client.Addresses))
}

// streams are connections to a server on a host that sends something all the time, as if somebody had logged in and
// watched the output of a program.
type streams struct {
	conns []net.Conn
	sent  *atomic.Int64 // the number of the last line that the server has sent to any of them
	port  uint16        // of the server
}

// openStreams opens several connections with the given addresses, because it is random which side sends the first
// packet that the connection tracking sees.
func openStreams(t *testing.T, from host, source string, to host, address string) streams {
	t.Helper()
	var listener net.Listener
	err := to.Do(func() (err error) {
		listener, err = net.Listen("tcp", net.JoinHostPort(address, "0"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	server := listener.Addr().(*net.TCPAddr).AddrPort()
	i := streams{sent: new(atomic.Int64), port: server.Port()}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				for err := error(nil); err == nil; time.Sleep(10 * time.Millisecond) {
					_, err = fmt.Fprintln(conn, i.sent.Add(1))
				}
			}()
			t.Cleanup(func() { conn.Close() })
		}
	}()
	for range 8 {
		conn, err := from.connect(server, connectTimeout, fromAddress(netip.MustParseAddr(source)))
		if err != nil {
			t.Fatalf("the host cannot be reached: %v", err)
		}
		t.Cleanup(func() { conn.Close() })
		i.conns = append(i.conns, conn)
	}
	return i
}

// openDatagrams is like openStreams, but the programs use UDP, and all of them send something. The result is the port of the server.
func openDatagrams(t *testing.T, from host, source string, to host, address string) uint16 {
	t.Helper()
	listen := func(h host, own string, server net.Addr) (conn *net.UDPConn) {
		err := h.Do(func() (err error) {
			if server == nil {
				conn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(own)})
			} else {
				conn, err = net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(own)}, server.(*net.UDPAddr))
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	repeat := func(send func() (int, error)) {
		for err := error(nil); !errors.Is(err, net.ErrClosed); time.Sleep(10 * time.Millisecond) { // All other errors can disappear.
			_, err = send()
		}
	}
	server := listen(to, address, nil)
	for range 8 {
		client := listen(from, source, server.LocalAddr())
		go repeat(func() (int, error) { return client.Write([]byte("request")) })
		go repeat(func() (int, error) { return server.WriteTo([]byte("answer"), client.LocalAddr()) })
	}
	return server.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

// countArrivals counts the packets for a TCP port and a UDP port that a host receives from now on. The result is a function that
// returns both numbers.
func (h host) countArrivals(t *testing.T, tcp, udp uint16) func() string {
	t.Helper()
	h.shell(t, fmt.Sprintf(`nft 'add table inet arrivals; add chain inet arrivals input { type filter hook input priority 0; }
		add rule inet arrivals input tcp dport %d counter; add rule inet arrivals input udp dport %d counter'`, tcp, udp))
	t.Cleanup(func() { h.shell(t, "nft delete table inet arrivals") })
	return func() string {
		t.Helper()
		return h.shell(t, "nft list table inet arrivals | grep -o 'packets [0-9]*'")
	}
}

// forge sends the first packet of a TCP connection with a forged sender to another computer in the network of an interface. As the
// frame is for all computers, the other one does not answer, but its connection tracking remembers the packet.
func (h host) forge(t *testing.T, device string, from, to netip.AddrPort) {
	t.Helper()
	source, destination := from.Addr(), to.Addr()
	segment := header.TCP(make([]byte, header.TCPMinimumSize))
	segment.Encode(&header.TCPFields{
		SrcPort: from.Port(), DstPort: to.Port(), SeqNum: 1, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 1000,
	})
	length := uint16(len(segment))
	segment.SetChecksum(^segment.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, source, destination, length)))
	var packet []byte
	protocol := uint16(unix.ETH_P_IP)
	if from.Addr().Is4() {
		ip := header.IPv4(make([]byte, header.IPv4MinimumSize))
		ip.Encode(&header.IPv4Fields{
			TotalLength: header.IPv4MinimumSize + length, TTL: 64, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: source, DstAddr: destination,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		packet = ip
	} else {
		ip := header.IPv6(make([]byte, header.IPv6MinimumSize))
		ip.Encode(&header.IPv6Fields{
			PayloadLength: length, TransportProtocol: header.TCPProtocolNumber, HopLimit: 64, SrcAddr: source, DstAddr: destination,
		})
		packet, protocol = ip, unix.ETH_P_IPV6
	}
	err := h.Do(func() error {
		link, err := net.InterfaceByName(device)
		if err != nil {
			return err
		}
		socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(socket)
		everybody := [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		return unix.Sendto(socket, append(packet, segment...), 0, &unix.SockaddrLinklayer{
			Protocol: binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, protocol)), Ifindex: link.Index, Halen: 6, Addr: everybody,
		})
	})
	if err != nil {
		t.Fatalf("cannot send a forged packet: %v", err)
	}
}

// expectAlive checks that everybody receives what the server sends from now on.
func (i streams) expectAlive(t *testing.T) {
	t.Helper()
	now := i.sent.Load()
	lost := 0
	for _, conn := range i.conns {
		conn.SetReadDeadline(time.Now().Add(connectTimeout / 4))
		lines := bufio.NewScanner(conn)
		for number := int64(0); number <= now; {
			if !lines.Scan() {
				lost++
				t.Logf("the connection has ended after the line %d of %d: %v", number, now, lines.Err())
				break
			}
			number, _ = strconv.ParseInt(lines.Text(), 10, 64)
		}
	}
	if lost > 0 {
		t.Errorf("%d of %d connections to the host do not work any more", lost, len(i.conns))
	}
}

// testPolicyRouting compares the routes and rules with the expected ones, and checks what does not use the bridge.
func testPolicyRouting(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Name = "vpn"
	config.Bridge.Routes = prefixes("0.0.0.0/0", "::/0")
	c, _ := startChain(t, h, config)
	got := h.shell(t, `{ ip -4 rule; ip -4 route show table 7367789; ip -6 rule; ip -6 route show table 7367789
		cat /proc/sys/net/ipv4/conf/vpn/rp_filter /proc/sys/net/ipv4/conf/vpn/src_valid_mark
		nft list table inet pallium-vpn; } | sed -E 's/([^[:blank:]])[[:blank:]]+/\1 /g; s/ $//'`)
	// Connections with the outside of the virtual machine, such as that of the harness
	got = regexp.MustCompile(`(?s)\tset (incoming|outgoing)_(tcp|udp)[46] \{\n\t\ttype inet_service \. ipv[46]_addr \. inet_service\n[^}]*\}\n\t\}\n\n`).
		ReplaceAllString(got, "")
	got = regexp.MustCompile(`\t\t(tcp|udp) sport \. ip6? daddr \. (tcp|udp) dport @(incoming|outgoing)_[^\n]*\n`).ReplaceAllString(got, "")
	want := `0: from all lookup local
32765: from all fwmark 0x706c6d lookup 7367789 proto 112
32766: from all lookup main
32767: from all lookup default
32768: from all iif lo lookup 7367789 proto 112
default via 10.112.108.33 dev vpn proto 112
0: from all lookup local
32765: from all fwmark 0x706c6d lookup 7367789 proto 112
32766: from all lookup main
32768: from all iif lo lookup 7367789 proto 112
default via fd70:616c:6c69:2::1 dev vpn proto 112 metric 1024 pref medium
2
1
table inet pallium-vpn {
	set reserved4 {
		type ipv4_addr
		flags interval
		elements = { 0.0.0.0/8, 10.0.0.0/8,
			     100.64.0.0/10, 127.0.0.0/8,
			     169.254.0.0/16, 172.16.0.0/12,
			     192.0.0.0/24, 192.0.2.0/24,
			     192.88.99.0/24, 192.168.0.0/16,
			     198.18.0.0/15, 198.51.100.0/24,
			     203.0.113.0/24, 224.0.0.0/4,
			     240.0.0.0/4 }
	}

	set reserved6 {
		type ipv6_addr
		flags interval
		elements = { ::,
			     ::1,
			     ::ffff:0.0.0.0/96,
			     64:ff9b::/96,
			     64:ff9b:1::/48,
			     100::/64,
			     2001::/23,
			     2001:db8::/32,
			     2002::/16,
			     2620:4f:8000::/48,
			     fc00::/7,
			     fe80::/10,
			     ff00::/8 }
	}

	set routes4 {
		type ipv4_addr
		flags interval
		elements = { 0.0.0.0/0 }
	}

	set routes6 {
		type ipv6_addr
		flags interval
		elements = { ::/0 }
	}

	chain output {
		type route hook output priority mangle; policy accept;
		meta mark != 0x00000000 return
		icmpv6 type 133-137 return
		meta l4proto != tcp ct direction reply return
		tcp flags != syn / syn,ack ct direction reply return
		ip daddr @reserved4 return
		ip6 daddr @reserved6 return
		ip daddr @routes4 meta mark set 0x00706c6d
		ip6 daddr @routes6 meta mark set 0x00706c6d
	}

	chain prerouting {
		type filter hook prerouting priority dstnat + 10; policy accept;
		iifname "vpn" fib daddr type local meta mark set 0x00706c6d
	}

	chain arrival {
		type filter hook prerouting priority raw; policy accept;
		iifname "vpn" ip daddr 127.0.0.0/8 drop
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "vpn" ct state established,related accept
		iifname "vpn" oifname != "vpn" drop
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "vpn" ip saddr 10.112.108.32/28 return
		oifname "vpn" ip6 saddr fd70:616c:6c69:2::/64 return
		oifname "vpn" masquerade
	}
}`
	if difference := compareLines(want, got); difference != "" {
		t.Errorf("the routes and rules differ:\n%s", difference)
	}

	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	h.expectSeenAs(t, public6, lab.WireGuard.IPv6)
	// A program that sets a mark chooses the route itself, for example a VPN.
	h.expectSeenAs(t, public4, lab.Client.IPv4, withMark(1))
	h.expectSeenAs(t, public6, lab.Client.IPv6, withMark(1))

	// The hop itself uses the default table of the host. Otherwise, its traffic would return to it.
	if err := c.first.AddRoutes(prefixes(public4+"/32", public6+"/128")...); err != nil {
		t.Fatal(err)
	}
	inSet(c.sets[0]).expectSeenAs(t, public4, lab.Client.IPv4)
	inSet(c.sets[0]).expectSeenAs(t, public6, lab.Client.IPv6)
}

// testReservedBypass routes everything through the session, even the traffic for the local network. Then the connection
// to the outside of the virtual machine is lost.
func testReservedBypass(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Routes = prefixes("0.0.0.0/0", "::/0")
	_, end := startChain(t, h, config)
	h.expectSeenAs(t, reserved4, lab.Client.IPv4)
	h.expectSeenAs(t, reserved6, lab.Client.IPv6)
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	if err := connectToBeacon(); err != nil {
		t.Errorf("the local network does not work: %v", err)
	}
	end()

	config.Bridge.ReservedBypass = false
	_, end = startChain(t, h, config)
	h.expectSeenAs(t, reserved4, lab.WireGuard.IPv4)
	h.expectSeenAs(t, reserved6, lab.WireGuard.IPv6)
	h.expectUnreachable(t, guard.Beacon)
	end()
	if err := connectToBeacon(); err != nil {
		t.Errorf("the local network does not work after the end of the session: %v", err)
	}
}

// testSecondBridge checks that the programs of the host use the bridge of the latest session, and that not a single packet bypasses the
// other one when this session starts and when it ends.
func testSecondBridge(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Routes = prefixes("0.0.0.0/0", "::/0")
	_, endFirst := startChain(t, h, config)

	// The packets that the host forwards for a session have another sender.
	h.shell(t, `nft 'add table inet direct; add chain inet direct postrouting { type filter hook postrouting priority 0; }
		add rule inet direct postrouting oifname "uplink" ip saddr 100.64.0.2 udp dport 9 counter'`)
	t.Cleanup(func() { h.shell(t, "nft delete table inet direct") })
	direct := func() string { return h.shell(t, "nft list table inet direct | grep -o 'packets [0-9]*'") }
	var sent atomic.Int64
	ctx, stop := context.WithCancel(t.Context())
	var group sync.WaitGroup
	group.Go(func() {
		for ; ctx.Err() == nil; time.Sleep(time.Millisecond) {
			err := h.Do(func() error { // Every packet belongs to a connection of its own, so that the rules apply to it.
				conn, err := net.Dial("udp", public4+":9")
				if err != nil {
					return err
				}
				_, err = conn.Write([]byte("text"))
				return errors.Join(err, conn.Close())
			})
			if err == nil {
				sent.Add(1)
			}
		}
	})
	defer group.Wait()
	defer stop()
	waitForMore := func() {
		t.Helper()
		before := sent.Load()
		eventually(t, func() error {
			if number := sent.Load() - before; number < 50 {
				return fmt.Errorf("a program has only sent %d packets", number)
			}
			return nil
		})
	}
	expectNone := func(moment string) {
		t.Helper()
		waitForMore()
		if got := direct(); got != "packets 0" {
			t.Errorf("at %s of the second session, packets have bypassed both: %s", moment, got)
		}
	}
	waitForMore()
	config.Tunnel = nil // The host forwards the traffic of this session to the router, which hides all addresses.
	_, endSecond := startChain(t, h, config)
	expectNone("the start")
	h.expectSeenAs(t, public4, lab.Client.IPv4)
	endSecond()
	expectNone("the end")
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	endFirst()
	waitForMore()
	if got := direct(); got == "packets 0" {
		t.Error("the test does not notice packets that bypass a session")
	}
}

// testHardwareAddresses checks that udev leaves the interfaces of a session alone. By default, it chooses other addresses
// for virtual interfaces, no matter whether their first connections already exist.
func testHardwareAddresses(t *testing.T, _ *services.Lab, h host, config chainConfig) {
	const addresses = "cd /sys/class/net; grep . kernel/address pallium0/address pallium1/address pallium-br0/address"
	h.shell(t, "udevadm control --stop-exec-queue; ip link add kernel type dummy")
	t.Cleanup(func() { h.shell(t, "udevadm control --start-exec-queue; ip link delete kernel") })
	config.Bridge.Ethernet = &network.EthernetBridge{}
	startChain(t, h, config)
	before := h.shell(t, addresses)
	h.shell(t, "udevadm control --start-exec-queue; udevadm settle")

	difference := compareLines(before, h.shell(t, addresses))
	if !strings.Contains(difference, "kernel/") {
		t.Errorf("udev has not replaced the address that the kernel has chosen:\n%s", before)
	}
	if strings.Contains(difference, "pallium") {
		t.Errorf("udev has replaced addresses that the session already used:\n%s", difference)
	}
}

func testBridgeName(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Name = "torbr"
	c, _ := startChain(t, h, config)
	if c.bridge.Inner.Name != "torbr" {
		t.Errorf("the bridge has the name %q", c.bridge.Inner.Name)
	}
	h.expectSeenAs(t, public4, lab.Client.IPv4)
	h.expectSeenAs(t, public6, lab.Client.IPv6)
	// Without routes in the configuration, the user can add them.
	h.shell(t, "ip route add "+public4+" dev torbr via "+network.OuterAddress(c.bridge.Networks[0]).String())
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
}

// testGeneratedName starts two sessions at the same time. The second one must not disturb the first one.
func testGeneratedName(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Routes = prefixes(public4 + "/32")
	first, _ := startChain(t, h, config)
	between := h.networkState(t)

	// Without a tunnel, because the server would not expect two clients with the same key.
	config.Tunnel, config.Bridge = nil, &bridgeConfig{Routes: prefixes(reserved4 + "/32")}
	second, end := startChain(t, h, config)
	names := []string{first.first.Outer.Name, first.bridge.Inner.Name, second.first.Outer.Name, second.bridge.Inner.Name}
	if got := strings.Join(names, " "); got != "pallium0 pallium1 pallium2 pallium3" {
		t.Errorf("got the names %s", got)
	}
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	h.expectSeenAs(t, reserved4, lab.Client.IPv4)
	if out := h.shell(t, "ip route get "+reserved4+" mark 7367790"); !strings.Contains(out, " dev pallium3 ") {
		t.Errorf("the second session has got the route %s", out)
	}
	end()
	h.expectState(t, between)
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
}

func testBridgeRoutes(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Routes = prefixes(public4+"/32", "1.0.0.0/8", public6+"/128") // The second route contains the first one.
	config.Bridge.ReservedBypass = false
	_, end := startChain(t, h, config)
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	h.expectSeenAs(t, public6, lab.WireGuard.IPv6)
	h.expectSeenAs(t, reserved4, lab.Client.IPv4)
	h.expectSeenAs(t, reserved6, lab.Client.IPv6)
	end()

	config.Bridge.Routes = prefixes("192.0.2.0/24")
	startChain(t, h, config)
	h.expectSeenAs(t, public4, lab.Client.IPv4)
	h.expectSeenAs(t, reserved4, lab.WireGuard.IPv4)
}

// testForwardedTraffic checks that a host that is the router of other computers does not route their traffic through
// the bridge.
func testForwardedTraffic(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Routes = prefixes("0.0.0.0/0", "::/0")
	// With this value, the kernel discards packets that arrive on another interface than it would use itself.
	h.shell(t, "sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1")
	t.Cleanup(func() { h.shell(t, "sysctl -qw net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2") })
	c, _ := startChain(t, h, config)
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	h.expectSeenAs(t, public6, lab.WireGuard.IPv6)
	thisMachine.expectSeenAs(t, public4, lab.Client.IPv4)
	thisMachine.expectSeenAs(t, public6, lab.Client.IPv6)

	// The session must not use the host as a router, except for the first hop.
	last := inSet(c.sets[1])
	last.shell(t, "ip route add 100.64.0.2 via "+network.InnerAddress(c.bridge.Networks[0]).String())
	const address = "100.64.0.2:4321"
	thisMachine.listen(t, 4321)
	conn, err := h.connect(netip.MustParseAddrPort(address), connectTimeout)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	last.expectUnreachable(t, address)
}

// testReversePath checks that the bridge works if the host discards packets that arrive on another interface than it would
// use itself. The session cannot rely on its own settings here: udev can apply the configuration of the system to a new
// interface when the session already uses it.
func testReversePath(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	h.shell(t, "sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1")
	t.Cleanup(func() { h.shell(t, "sysctl -qw net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2") })
	config.Bridge.Routes = prefixes("0.0.0.0/0", "::/0")
	startChain(t, h, config)
	h.shell(t, "sysctl -qw net.ipv4.conf.pallium1.rp_filter=1")
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)

	// The user can let other computers use the bridge as well.
	const rule = "iif downlink lookup 7367789"
	h.shell(t, "ip -4 rule add "+rule+"; ip -6 rule add "+rule)
	t.Cleanup(func() { h.shell(t, "ip -4 rule delete "+rule+"; ip -6 rule delete "+rule) })
	thisMachine.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	thisMachine.expectSeenAs(t, public6, lab.WireGuard.IPv6)

	// The kernel has no such filter for IPv6, but firewalld creates this rule.
	h.shell(t, `nft 'add table inet test; add chain inet test prerouting { type filter hook prerouting priority 10; }
		add rule inet test prerouting meta nfproto ipv6 fib saddr . mark . iif oif missing drop'`)
	t.Cleanup(func() { h.shell(t, "nft delete table inet test") })
	h.expectSeenAs(t, public6, lab.WireGuard.IPv6)
}

// testNoDefaultRoute checks that a host uses the bridge for destinations to which it has no route itself.
func testNoDefaultRoute(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	h.shell(t, "ip -6 route delete default; ip -4 route delete default; ip -4 route add "+lab.WireGuard.IPv4.String()+" via 203.0.113.1")
	t.Cleanup(func() {
		h.shell(t, "ip -4 route delete "+lab.WireGuard.IPv4.String()+`
			ip -4 route add default via 203.0.113.1; ip -6 route add default via 2001:db8:203::1`)
	})
	h.expectUnreachable(t, public4+":80")
	h.expectUnreachable(t, "["+public6+"]:80")
	config.Bridge.Routes = prefixes("0.0.0.0/0", "::/0")
	startChain(t, h, config)
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	h.expectSeenAs(t, public6, lab.WireGuard.IPv6)
}

// machine is a computer without a configured network, which stands for a virtual machine.
type machine struct {
	host
	set *netns.Namespace
}

func newMachine(t *testing.T) machine {
	t.Helper()
	set := createSet(t, netns.Config{EtcDir: sharedDir(t)}) // It has a resolv.conf of its own.
	return machine{inSet(set), set}
}

// attach connects a virtual machine with a bridge as the documentation recommends: the bridge is the "bridged adapter",
// which virtualization software implements with a macvtap or a similar device.
func (h host) attach(t *testing.T, bridge string, m machine) {
	t.Helper()
	h.shell(t, fmt.Sprintf("ip link add link %s name vm0 type macvlan mode bridge; ip link set vm0 netns %d name eth0", bridge, m.set.PID()))
}

// configure uses a DHCP client to configure the interface eth0 and the DNS servers, which it returns.
func (m machine) configure(t *testing.T) string {
	t.Helper()
	// AppArmor would not allow the DHCP client to use other files than usual, so it needs another name.
	return m.shell(t, `cd `+t.TempDir()+`; cp "$(command -v dhclient)" client; touch leases
		cat > script <<-'END'
			#!/bin/sh
			case $reason in
			PREINIT) ip link set "$interface" up ;;
			BOUND) ip address add "$new_ip_address/$new_subnet_mask" dev "$interface"
				ip route add default via "$new_routers"
				printf 'nameserver %s\n' $new_domain_name_servers > /etc/resolv.conf
				echo "$new_domain_name_servers" > dns ;;
			esac
		END
		chmod +x script
		./client -4 -1 -q -sf $PWD/script -lf $PWD/leases -pf $PWD/pid eth0 2> log || { cat log; exit 1; }
		cat dns; kill $(cat pid)`)
}

// waitForIPv6 waits until the interface eth0 has a global address and a default route, which come from router
// advertisements.
func (m machine) waitForIPv6(t *testing.T) {
	t.Helper()
	eventually(t, func() error {
		out := m.shell(t, `ip -6 address show dev eth0 scope global -tentative; ip -6 route show default`)
		if !strings.Contains(out, "inet6 fd70:616c:6c69:") || !strings.Contains(out, "default via fe80::") {
			return fmt.Errorf("the router advertisements have no effect:\n%s", out)
		}
		return nil
	})
}

// testBridgeDHCP connects a virtual machine with the bridge.
func testBridgeDHCP(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Name, config.Bridge.DHCP = "torbr", true
	c, _ := startChain(t, h, config)
	m := newMachine(t)
	h.attach(t, "torbr", m)

	dns := m.configure(t)
	if want := network.OuterAddress(c.bridge.Networks[0]).String(); dns != want {
		t.Errorf("the DHCP server announces the DNS server %q instead of %s", dns, want)
	}
	m.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	m.waitForIPv6(t)
	m.expectSeenAs(t, public6, lab.WireGuard.IPv6)
	h.expectSeenAs(t, public4, lab.Client.IPv4)

	// The kernel does not leave out any checksums. The other end is in the last set.
	for _, end := range []struct {
		host
		name string
	}{{h, "torbr"}, {inSet(c.sets[1]), bridgeName}} {
		if out := end.shell(t, "ethtool -k "+end.name+" | grep ^tx-checksumming"); out != "tx-checksumming: off" {
			t.Errorf("%s: %s", end.name, out)
		}
	}
}

// testBridgeDNS checks which DNS servers other computers get.
func testBridgeDNS(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Name, config.Bridge.DHCP = "torbr", true
	config.Bridge.DNS = []netip.Addr{
		netip.MustParseAddr(public4), netip.MustParseAddr(public6), lab.WireGuard.DNS.IPv4,
	}
	_, end := startChain(t, h, config)
	m := newMachine(t)
	h.attach(t, "torbr", m)
	if got, want := m.configure(t), public4+" "+lab.WireGuard.DNS.IPv4.String(); got != want {
		t.Errorf("the DHCP server announces %q instead of %q", got, want)
	}
	m.waitForIPv6(t)
	if got := m.askForDNS(t); got != public6 {
		t.Errorf("the DHCPv6 server announces %q instead of %s", got, public6)
	}
	// All of them can be used.
	for _, server := range config.Bridge.DNS {
		if out := m.shell(t, "dig +short +tries=1 +timeout=20 @"+server.String()+" web.test"); out != lab.Web.IPv4.String() {
			t.Errorf("the DNS server %s has answered %q", server, out)
		}
	}
	end()

	// A server that is only available in the last set, such as a DNS proxy: pallium passes the queries on.
	config.Bridge.DNS = []netip.Addr{netip.MustParseAddr("127.0.0.1"), lab.WireGuard.DNS.IPv4}
	c, end := startChain(t, h, config)
	m = newMachine(t)
	h.attach(t, "torbr", m)
	server4, server6 := network.OuterAddress(c.bridge.Networks[0]).String(), network.OuterAddress(c.bridge.Networks[1]).String()
	if got := m.configure(t); got != server4 {
		t.Errorf("the DHCP server announces the DNS server %q instead of %s", got, server4)
	}
	m.waitForIPv6(t)
	if got := m.askForDNS(t); got != server6 {
		t.Errorf("the DHCPv6 server announces %q instead of %s", got, server6)
	}
	// Even with a route, the previous set cannot use this server, because it only serves the machines at the bridge.
	previous := inSet(c.sets[0])
	previous.shell(t, fmt.Sprintf("ip route add %s via %s; ip route add %s via %s", server4, network.InnerAddress(c.second.Networks[0]),
		server6, network.InnerAddress(c.second.Networks[1])))
	query := func(h host, options string) string {
		t.Helper()
		return h.shell(t, "dig +short +tries=1 +timeout=20 "+options+" || true")
	}
	for _, server := range []string{server4, server6} {
		previous.shell(t, "ping -q -c 1 -W 20 "+server)
		for _, protocol := range []string{"+notcp", "+tcp"} {
			// The first server does not exist yet.
			if out := query(m.host, protocol+" web.test @"+server); out != lab.Web.IPv4.String() {
				t.Errorf("the DNS server %s has answered %q (%s)", server, out, protocol)
			}
			if out := query(previous, protocol+" web.test @"+server); !strings.Contains(out, "connection refused") {
				t.Errorf("another network gets the answer %q from the DNS server %s (%s)", out, server, protocol)
			}
		}
	}
	end()
	config.Bridge.DNS = nil // The local server is the default.
	c, _ = startChain(t, h, config)
	serveDNS(t, inSet(c.sets[1]), "127.0.0.1:53", lab.Web.IPv4)
	m = newMachine(t)
	h.attach(t, "torbr", m)
	if out := query(m.host, "proxy.test @"+m.configure(t)); out != lab.Web.IPv4.String() {
		t.Errorf("the DNS server has answered %q", out)
	}
}

// askForDNS uses a DHCPv6 client that has an address and asks only for further information. It returns the last DNS
// server.
func (m machine) askForDNS(t *testing.T) string {
	t.Helper()
	return m.shell(t, `cd `+t.TempDir()+`; cp "$(command -v dhclient)" client; touch leases
		printf '#!/bin/sh\necho "$new_dhcp6_name_servers" >> dns' > script; chmod +x script
		./client -6 -S -1 -q -sf $PWD/script -lf $PWD/leases -pf $PWD/pid eth0 2> log || { cat log; exit 1; }
		tail -1 dns; kill $(cat pid) 2> /dev/null || true`)
}

// serveDNS starts a server in a set that answers all queries with the same address.
func serveDNS(t *testing.T, h host, address string, answer netip.Addr) {
	t.Helper()
	var conn net.PacketConn
	err := h.Do(func() (err error) {
		conn, err = net.ListenPacket("udp", address)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 512)
		for {
			n, client, err := conn.ReadFrom(buffer)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil || n < 12 {
				continue
			}
			// The answer repeats the question and refers to its name. Everything after the question is left out.
			end := 12
			for end < n && buffer[end] != 0 {
				end += int(buffer[end]) + 1
			}
			end = min(end+5, n)
			response := append([]byte{buffer[0], buffer[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, buffer[12:end]...)
			response = append(response, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4)
			conn.WriteTo(append(response, answer.AsSlice()...), client)
		}
	}()
}

// addTap connects a virtual machine with a host. The interface tap0 of the host is not active.
func addTap(t *testing.T, h host, m machine) {
	t.Helper()
	cable(t, h, "tap0", m, "eth0")
	t.Cleanup(func() { h.shell(t, "ip link delete tap0") })
	// The kernel does not forget completely that an interface has been active, so this has to be the case before the test.
	h.shell(t, "ip link set tap0 up; ip link set tap0 down")
}

// testEthernetBridge connects a virtual machine whose interface exists already, such as a TAP device.
func testEthernetBridge(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	m := newMachine(t)
	addTap(t, h, m)
	h.expectRestored(t)

	config.Bridge.DHCP, config.Bridge.Routes = true, prefixes("0.0.0.0/0", "::/0")
	config.Bridge.Ethernet = &network.EthernetBridge{Devices: []string{"tap0"}}
	c, end := startChain(t, h, config)
	if out := h.shell(t, `bridge -o link | sed -E 's/@[^:]*//; s/^[0-9]+: ([^:]*):.* (master [^ ]*).*/\1 \2/' | sort`); out !=
		"pallium1 master pallium-br0\ntap0 master pallium-br0" {
		t.Errorf("got the ports\n%s", out)
	}
	expect := func(t *testing.T) {
		t.Helper()
		m.expectSeenAs(t, public4, lab.WireGuard.IPv4)
		m.expectSeenAs(t, public6, lab.WireGuard.IPv6)
		h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
		h.expectSeenAs(t, public6, lab.WireGuard.IPv6)
	}
	m.configure(t)
	m.waitForIPv6(t)
	expect(t)
	address := network.InnerAddress(c.bridge.Networks[0]).String()
	m.shell(t, "ping -q -c 1 -W 20 "+address) // the host

	// The host can filter the traffic of Ethernet bridges as if it was a router, for example if Docker runs there.
	h.shell(t, `modprobe br_netfilter; sysctl -w net.bridge.bridge-nf-call-iptables=1 net.bridge.bridge-nf-call-ip6tables=1`)
	expect(t)
	end()

	// This applies to rules that exist before the session, too.
	h.shell(t, "iptables -P FORWARD DROP; ip6tables -P FORWARD DROP")
	t.Cleanup(func() { h.shell(t, "nft delete table ip filter; nft delete table ip6 filter") })
	h.expectRestored(t)
	startChain(t, h, config)
	// The router has another link-local address now.
	m.shell(t, "echo 1 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6; echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6")
	m.waitForIPv6(t)
	expect(t)
}

func testEthernetBridgeName(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	config.Bridge.Name = "torbr"
	config.Bridge.Ethernet = &network.EthernetBridge{Name: "switch"}
	c, end := startChain(t, h, config)
	h.shell(t, "ip link show type bridge | grep -q ' switch: '; ip link show master switch | grep -q ' torbr@'")
	h.shell(t, "ip address show dev switch | grep -q 'inet "+network.InnerAddress(c.bridge.Networks[0]).String()+"/'")
	h.shell(t, "ip route add "+public4+" dev switch via "+network.OuterAddress(c.bridge.Networks[0]).String())
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	end()

	config.Bridge.Name, config.Bridge.Ethernet.Name = "", ""
	startChain(t, h, config)
	h.shell(t, "ip link show type bridge | grep -q ' pallium-br0: '; ip link show master pallium-br0 | grep -q ' pallium1@'")
}

// testBridgeErrors checks that the user learns the reason for a failure, and that nothing remains. The caller compares
// the state of the network.
func testBridgeErrors(t *testing.T, _ *services.Lab, h host, config chainConfig) {
	h.shell(t, "ip link add other type bridge; ip link add member type dummy; ip link set member master other")
	t.Cleanup(func() { h.shell(t, "ip link delete member; ip link delete other") })
	for _, test := range []struct {
		name   string
		change func(*chainConfig)
		want   string
	}{
		{"duplicate name", func(c *chainConfig) { c.Bridge.Name = "eth0" },
			`cannot create the bridge: there is already a network interface with the name "eth0"`},
		{"duplicate name of the Ethernet bridge", func(c *chainConfig) { c.Bridge.Ethernet = &network.EthernetBridge{Name: "other"} },
			`cannot create the bridge: there is already a network interface with the name "other"`},
		{"missing device", func(c *chainConfig) { c.Bridge.Ethernet = &network.EthernetBridge{Devices: []string{"missing"}} },
			`cannot create the bridge: there is no network interface with the name "missing"`},
		{"device of another bridge", func(c *chainConfig) { c.Bridge.Ethernet = &network.EthernetBridge{Devices: []string{"member"}} },
			`cannot create the bridge: the network interface member already belongs to another one, such as a bridge`},
		{"long name", func(c *chainConfig) { c.Bridge.Name = "sixteen-letters-" },
			"cannot create the network interfaces sixteen-letters- and bridge: numerical result out of range"},
		{"route without IPv6", func(c *chainConfig) {
			c.Versions, c.Tunnel, c.Bridge.Routes = []network.Version{network.IPv4}, nil, prefixes("::/0")
		}, "cannot create the bridge: cannot add a route to ::/0, because the link does not support this IP version"},
		{"duplicate name of the first link", func(c *chainConfig) { c.Name = "eth0" },
			`cannot connect the first namespace with the host: there is already a network interface with the name "eth0"`},
		{"missing outbound interface", func(c *chainConfig) { c.OutboundInterface = "missing" },
			`cannot connect the first namespace with the host: there is no network interface with the name "missing"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			h.expectRestored(t)
			bridge := *config.Bridge
			config := config
			config.Bridge = &bridge
			test.change(&config)
			expectChainError(t, h, config, test.want)
		})
	}
}

func testBridgeRequiresRoot(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	account, err := user.Lookup("tester")
	if err != nil {
		t.Fatal(err)
	}
	config.Directory = t.TempDir()
	h.shell(t, "chown tester "+config.Directory+"; chmod 711 $(dirname "+config.Directory+")")
	executable, arguments := chainCommand(t, config)
	for _, enter := range [][]string{
		nil,
		{"unshare", "--user", "--map-root-user"}, // This root has no power over the network of the host.
	} {
		args := append(append(enter, executable), arguments...)
		out, err := lab.Client.CommandAs(t.Context(), account, args[0], args[1:]...).CombinedOutput()
		if want := "Error: cannot change the network of the host: this requires root privileges"; err == nil ||
			strings.TrimSpace(string(out)) != want {
			t.Errorf("%v: got %q (%v), want %q", enter, out, err, want)
		}
	}
}

// testBridgeRestore kills a session. The next one has to clean up after it.
func testBridgeRestore(t *testing.T, lab *services.Lab, h host, config chainConfig) {
	m := newMachine(t)
	addTap(t, h, m)
	config.Bridge.Routes = prefixes("0.0.0.0/0", "::/0")
	config.Bridge.Ethernet = &network.EthernetBridge{Devices: []string{"tap0"}}
	before := h.networkState(t)

	process := startChainProcess(t, lab, config)
	h.expectSeenAs(t, public4, lab.WireGuard.IPv4)
	process.kill(t)
	h.waitForRemoval(t, "pallium0")
	h.waitForRemoval(t, "pallium1")
	if difference := compareLines(before, h.networkState(t)); !strings.Contains(difference, "pallium-br0") {
		t.Errorf("the session has cleaned up although it was killed:\n%s", difference)
	}

	config.Bridge = nil
	c, end := startChain(t, h, config)
	inSet(c.sets[1]).expectSeenAs(t, public4, lab.WireGuard.IPv4)
	h.expectSeenAs(t, public4, lab.Client.IPv4)
	end()
	h.expectState(t, before)
}
