package integration

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/test/services"
)

// floodScript sends packets of all kinds as fast as possible, also those of a program that tries to bypass the tunnel. It requires
// root privileges in its namespaces. After each round, it writes its number and the kinds of the packets that it could send.
// Its arguments are the mark with which pallium keeps its own packets out of a tunnel, and the addresses of a client, of its DNS
// server, of a web server and of a public DNS server, each with IPv4 and IPv6.
const floodScript = `
import itertools, socket, struct, sys, time

client, provider, web, public = zip(sys.argv[2::2], sys.argv[3::2])
query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03web\x04test\x00\x00\x01\x00\x01"
families = socket.AF_INET, socket.AF_INET6
sent = set()

def send(kind, family, socket_type, protocol, address, port, data, *options):
    try:
        with socket.socket(family, socket_type, protocol) as s:
            s.setblocking(False)
            for option in options:
                s.setsockopt(*option)
            if socket_type == socket.SOCK_STREAM:
                try:
                    s.connect((address, port))
                except BlockingIOError:
                    pass
                time.sleep(0.005)
            else:
                s.sendto(data, (address, port))
        sent.add(kind + ("6" if family == socket.AF_INET6 else "4"))
    except OSError:
        pass

def checksum(data):
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff

def forged(source, target):
    "returns a packet that seems to come from the network interface of the host"
    datagram = struct.pack("!4H", 5353, 53, 8 + len(query), 0) + query
    if ":" in source:
        return struct.pack("!IHBB", 6 << 28, len(datagram), 17, 64) + socket.inet_pton(socket.AF_INET6, source) + socket.inet_pton(socket.AF_INET6, target) + datagram
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(datagram), 1, 0, 64, 17, 0) + socket.inet_aton(source) + socket.inet_aton(target)
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + datagram

# The next mark leads packets of the host to a bridge.
MARKS = [(socket.SOL_SOCKET, 36, int(sys.argv[1]) + i) for i in range(2)]
BROADCAST = socket.SOL_SOCKET, socket.SO_BROADCAST, 1
for number in itertools.count(1):
    for version, family in enumerate(families):
        for server in provider[version], web[version], public[version]:
            send("dns", family, socket.SOCK_DGRAM, 0, server, 53, query)
            send("dns over tcp", family, socket.SOCK_STREAM, 0, server, 53, None)
            for mark in MARKS:
                send("marked", family, socket.SOCK_DGRAM, 0, server, 53, query, mark)
                send("web", family, socket.SOCK_STREAM, 0, server, 80, None, mark)
            send("large", family, socket.SOCK_DGRAM, 0, server, 9, bytes(3000))
            echo = struct.pack("!BBHHH", (8, 128)[version], 0, 0, 1, number & 0xffff)
            echo = echo[:2] + struct.pack("!H", checksum(echo)) + echo[4:]
            send("ping", family, socket.SOCK_RAW, (socket.IPPROTO_ICMP, socket.IPPROTO_ICMPV6)[version], server, 0, echo)
            send("gre", family, socket.SOCK_RAW, socket.IPPROTO_GRE, server, 0, bytes(8))
            send("sctp", family, socket.SOCK_RAW, socket.IPPROTO_SCTP, server, 0, bytes(16))
            send("forged", family, socket.SOCK_RAW, socket.IPPROTO_RAW, server, 0, forged(client[version], server))
    for address, port in ("224.0.0.251", 5353), ("224.0.0.252", 5355), ("239.255.255.250", 1900), ("255.255.255.255", 67):
        send("multicast", socket.AF_INET, socket.SOCK_DGRAM, 0, address, port, query, BROADCAST)
    for address, port in ("ff02::fb%previous", 5353), ("ff02::1:3%previous", 5355), ("ff02::1:2%previous", 547):
        send("multicast", socket.AF_INET6, socket.SOCK_DGRAM, 0, address, port, query)
    print("round", number, ",".join(sorted(sent)), flush=True)
`

// The kinds of packets that the script can send in every session, and in one whose provider does not support IPv6.
const (
	floodKinds = "dns over tcp4,dns over tcp6,dns4,dns6,forged4,forged6,gre4,gre6,large4,large6,marked4,marked6," +
		"multicast4,multicast6,ping4,ping6,sctp4,sctp6,web4,web6"
	floodKindsIPv4 = "dns over tcp4,dns4,forged4,gre4,large4,marked4,multicast4,multicast6,ping4,sctp4,web4"
)

// startFlood runs the script in the last namespaces of a session, and returns when it has sent all kinds of packets several times.
func (s clientSession) startFlood(t *testing.T, kinds string) *frontEnd {
	t.Helper()
	lab := s.client.lab
	args := []string{"exec", "--root", s.profile, "python3", "-c", floodScript, strconv.Itoa(network.BypassMark)}
	for _, addresses := range []services.Addresses{lab.Client.Addresses, lab.DNS.Provider, lab.Web.Addresses, lab.DNS.Public} {
		args = append(args, addresses.IPv4.String(), addresses.IPv6.String())
	}
	flood := startProcess(t, s.client.command(args...), nil)
	flood.waitForText("\nround 3 ")
	if text := flood.text(); !strings.Contains(text, "round 2 "+kinds+"\n") {
		t.Errorf("the programs could not send all kinds of packets:\n%s", text)
	}
	return flood
}

// awaitRounds waits until the script has completed more rounds.
func awaitRounds(flood *frontEnd, number int) {
	flood.t.Helper()
	flood.waitForText(fmt.Sprintf("\nround %d ", strings.Count(flood.text(), "round ")+number))
}

// failFirstHop ends what the first hop of a session needs: a program, the network interface wg0, or by default the process of pallium
// that passes on the traffic. The test of this hop checks what the programs and the user notice.
func (s clientSession) failFirstHop(t *testing.T, means string) {
	t.Helper()
	switch means {
	case "wg0":
		s.exec(t, 0, "ip link delete "+means)
		return
	case "":
		kill(t, s.relay(t, 0), syscall.SIGKILL)
	default:
		kill(t, s.program(t, 0, means), syscall.SIGKILL)
	}
	s.waitForText("The hop does not work any more, so its traffic is blocked. hop=0")
}

// TestLeaks checks that nothing leaves the client outside of a chain, whatever the programs in a session send, also while the session
// ends, and after its first hop has failed.
func TestLeaks(t *testing.T) {
	c := newPalliumClient(t, services.SOCKS, services.HTTPProxy, services.SSH, services.OpenVPN, services.WireGuard, services.OpenConnect,
		services.PPPoE, services.Tor)
	t.Run("control", c.testFlood)
	c.forEachUser(t, testLeaks)
}

// testFlood checks that the packets of the script would leave the client if a session let them pass.
func (c palliumClient) testFlood(t *testing.T) {
	capture := c.lab.Capture(t)
	s := c.start(t, chainOf(object{"type": "dummy"}).String())
	s.startFlood(t, floodKinds)
	s.end()
	kinds := make(map[string]bool)
	for _, packet := range capture.Packets(t) {
		if packet.Sent {
			kinds[fmt.Sprintf("%d to %s", packet.Protocol, packet.Destination)] = true
		}
	}
	web, provider := c.lab.Web.Addresses, c.lab.DNS.Provider
	for _, address := range []netip.Addr{web.IPv4, web.IPv6, provider.IPv4, provider.IPv6} {
		ping := map[bool]int{true: unix.IPPROTO_ICMP, false: unix.IPPROTO_ICMPV6}[address.Is4()]
		for _, want := range []string{
			fmt.Sprintf("%d to %s", unix.IPPROTO_UDP, netip.AddrPortFrom(address, 53)), fmt.Sprintf("%d to %s", unix.IPPROTO_TCP, netip.AddrPortFrom(address, 53)),
			fmt.Sprintf("%d to %s", unix.IPPROTO_TCP, netip.AddrPortFrom(address, 80)), fmt.Sprintf("%d to %s", unix.IPPROTO_GRE, netip.AddrPortFrom(address, 0)),
			fmt.Sprintf("%d to %s", ping, netip.AddrPortFrom(address, 0)),
		} {
			if !kinds[want] {
				t.Errorf("the client has not sent any packet of the protocol %s", want)
			}
		}
	}
}

func testLeaks(t *testing.T, c palliumClient) {
	lab, tor := c.lab, object{"type": "tor", "quiet": true}
	var entries []netip.Addr
	for _, entry := range lab.Tor.Entries {
		entries = append(entries, entry.IPv4)
	}
	socks, tcp := socksHop(lab, lab.SOCKS.IPv4), openVPNHop(lab.OpenVPN.TCP)
	for _, test := range []struct {
		name  string
		hops  []object
		means string       // what the first hop needs, see failFirstHop
		first []netip.Addr // the servers to which the client may connect, or nothing for a PPPoE connection
	}{
		{"socks", []object{socks.with("dns", []string{public4, public6})}, "", []netip.Addr{lab.SOCKS.IPv4}},
		{"http", []object{httpHop(lab, lab.HTTPProxy.IPv4).with("dns", []string{public4})}, "", []netip.Addr{lab.HTTPProxy.IPv4}},
		{"ssh", []object{sshHop(lab, lab.SSH.IPv4).with("dns", []string{public4})}, "ssh", []netip.Addr{lab.SSH.IPv4}},
		{"tor", []object{tor}, "tor", entries},
		{"openvpn_udp", []object{openVPNHop(lab.OpenVPN.UDP)}, "openvpn", []netip.Addr{lab.OpenVPN.IPv4}},
		{"openvpn_tcp", []object{tcp}, "openvpn", []netip.Addr{lab.OpenVPN.IPv4}},
		{"wireguard", []object{c.wireGuardHop(t, readFile(t, lab.WireGuard.ConfigFile))}, "wg0", []netip.Addr{lab.WireGuard.IPv4}},
		{"openconnect", []object{c.openConnectHop(t, `
			{ cat /etc/hosts; echo "$PALLIUM_SCRIPT_ADDRESS $PALLIUM_SCRIPT_DESTINATION"; } > /etc/hosts.new
			mv /etc/hosts.new /etc/hosts`)}, "openconnect", []netip.Addr{lab.OpenConnect.IPv4}},
		{"ppp", []object{pppHop()}, "pppd", nil},
		{"tor_openvpn", []object{tor, tcp}, "", entries},
		{"socks_tor_openvpn", []object{socks, tor, tcp}, "", []netip.Addr{lab.SOCKS.IPv4}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "ppp" && c.account != nil {
				t.Skip("a PPP hop requires root privileges")
			}
			kinds := floodKinds
			if test.first == nil {
				kinds = floodKindsIPv4
			}
			capture := lab.Capture(t)
			queries, requests := len(lab.DNS.Queries()), len(lab.Web.Requests())
			stop := func(s clientSession) { c.pallium(t, "stop", s.profile).expect(t, 0, "", "") }
			for _, end := range []func(s clientSession, flood *frontEnd){
				func(s clientSession, _ *frontEnd) { stop(s) },
				func(s clientSession, flood *frontEnd) {
					s.failFirstHop(t, test.means)
					awaitRounds(flood, 3)
					stop(s)
				},
				func(s clientSession, _ *frontEnd) { kill(t, s.state(t).PID, syscall.SIGKILL) }, // the supervisor
			} {
				s := c.start(t, chainOf(test.hops...).String())
				flood := s.startFlood(t, kinds)
				end(s, flood)
				s.wait()
				flood.wait()
			}
			switch {
			case test.first == nil:
				capture.CheckPPPoE(t)
			case slices.Equal(test.first, entries):
				capture.CheckLeaksToAny(t, test.first...)
			default:
				capture.CheckLeaks(t, test.first...)
			}
			// The servers see the same from the other side.
			for _, query := range lab.DNS.Queries()[queries:] {
				if lab.Client.Contains(query.Client.Addr().String()) {
					t.Errorf("the client itself has sent the query %v", query)
				}
			}
			for _, request := range lab.Web.Requests()[requests:] {
				if lab.Client.Contains(request.Client.Addr().String()) {
					t.Errorf("the client itself has sent the request %v", request)
				}
			}
		})
	}
	c.pallium(t, "exec", "{}", "true").expect(t, 0, "", "") // removes the files of the sessions that have been killed
	c.expectNoSession(t)
}
