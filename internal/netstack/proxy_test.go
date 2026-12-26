package netstack

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/blechschmidt/pallium/internal/proxy"
)

// testProxy is a SOCKS 5 proxy that plays the role of all servers: they send back what they receive. If the port of a server
// is less than 100, it is the code with which the proxy rejects the connection.
type testProxy struct {
	t       *testing.T
	address netip.AddrPort
	// noUDP makes the proxy reject datagrams.
	noUDP bool

	mu sync.Mutex // protects the following fields
	// password is that of the user "alice". If it is empty, everybody can use the proxy.
	password string
	// servers contains the destinations of the connections.
	servers []netip.AddrPort
	// controls contains the connections of the associations, and ended the number of those that the client has closed.
	controls []net.Conn
	ended    int
}

func startTestProxy(t *testing.T, p *testProxy) *testProxy {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.t, p.address = t, listener.Addr().(*net.TCPAddr).AddrPort()
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go p.serve(conn)
		}
	}()
	return p
}

func (p *testProxy) serve(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(testTimeout))
	read := func(size int) []byte {
		data := make([]byte, size)
		io.ReadFull(conn, data)
		return data
	}
	method, secret := byte(0), p.currentPassword()
	if secret != "" {
		method = 2
	}
	if offer := read(3); offer[2] != method {
		conn.Write([]byte{5, 0xff})
		return
	}
	conn.Write([]byte{5, method})
	if secret != "" {
		username := read(int(read(2)[1]))
		password := read(int(read(1)[0]))
		if string(username) != "alice" || string(password) != secret {
			conn.Write([]byte{1, 1})
			return
		}
		conn.Write([]byte{1, 0})
	}
	request := read(4)
	server := parseTestAddress(read(map[byte]int{1: 6, 4: 18}[request[3]]))
	switch {
	case request[1] == 3 && p.noUDP:
		conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	case request[1] == 3:
		p.associate(conn)
	case server.Port() < 100:
		conn.Write([]byte{5, byte(server.Port()), 0, 1, 0, 0, 0, 0, 0, 0})
	default:
		p.mu.Lock()
		p.servers = append(p.servers, server)
		p.mu.Unlock()
		conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		io.Copy(conn, conn)
	}
}

func (p *testProxy) currentPassword() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.password
}

func (p *testProxy) changePassword(password string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.password = password
}

// destinations returns the servers to which the proxy has connected.
func (p *testProxy) destinations() []netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.servers)
}

func parseTestAddress(data []byte) netip.AddrPort {
	address, _ := netip.AddrFromSlice(data[:len(data)-2])
	return netip.AddrPortFrom(address, binary.BigEndian.Uint16(data[len(data)-2:]))
}

// associate sends all datagrams back until the client closes the connection.
func (p *testProxy) associate(conn net.Conn) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		p.t.Error(err)
		return
	}
	defer relay.Close()
	go func() {
		buffer := make([]byte, 1<<16)
		for {
			size, client, err := relay.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			relay.WriteToUDPAddrPort(buffer[:size], client)
		}
	}()
	p.mu.Lock()
	p.controls = append(p.controls, conn)
	p.mu.Unlock()
	port := relay.LocalAddr().(*net.UDPAddr).Port
	conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, byte(port >> 8), byte(port)})
	io.Copy(io.Discard, conn)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ended++
}

func (p *testProxy) associations() (all, ended int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.controls), p.ended
}

// config returns the configuration of a stack that uses the proxy.
func (p *testProxy) config() Config {
	config := newConfig(netip.AddrPort{})
	config.Proxy = &proxy.Server{Protocol: proxy.SOCKS5, Address: p.address}
	if password := p.currentPassword(); password != "" {
		config.Proxy.Username, config.Proxy.Password = "alice", password
	}
	return config
}

// newPrograms starts a stack that uses the proxy, and returns the one of the programs.
func (p *testProxy) newPrograms() *stack.Stack {
	p.t.Helper()
	inner, outer := newDevices(p.t)
	s, err := serve(outer, p.config())
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(s.stack.stack.Close)
	return newProgramsAt(p.t, inner)
}

// newDevice starts a stack that uses the proxy, for a test that processes single packets.
func (p *testProxy) newDevice() testDevice {
	p.t.Helper()
	device := testDevice{channel.New(queueSize, testMTU, "")}
	s, err := newStack(device, p.config())
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(s.stack.Close)
	return device
}

// proxiedServers contains a server for each of the versions. Only the proxy can reach it.
var proxiedServers = map[string]netip.Addr{
	"IPv4": netip.MustParseAddr("198.51.100.80"), "IPv6": netip.MustParseAddr("2001:db8:1::80"),
}

func TestProxyTCP(t *testing.T) {
	for _, password := range []string{"", "secret"} {
		forEachVersion(t, func(t *testing.T, v version) {
			p := startTestProxy(t, &testProxy{password: password})
			programs := p.newPrograms()
			server := netip.AddrPortFrom(proxiedServers[v.name], 443)
			conn, err := dialTCP(t, programs, server)
			if err != nil {
				t.Fatal(err)
			}
			request := make([]byte, 5<<20)
			rand.Read(request)
			go func() {
				conn.Write(request)
				conn.CloseWrite()
			}()
			if response, err := io.ReadAll(conn); err != nil || !bytes.Equal(response, request) {
				t.Errorf("The program has received %d other bytes instead of %d (%v).", len(response), len(request), err)
			}
			if got := p.destinations(); len(got) != 1 || got[0] != server {
				t.Errorf("The proxy has connected to %v instead of %v.", got, server)
			}
		})
	}
}

// TestProxyErrors checks what a program gets to know if the proxy does not connect it with a server.
func TestProxyErrors(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		type answer struct {
			protocol int
			start    []byte // the type and the code
		}
		icmp := func(ipv4 header.ICMPv4Code, ipv6 header.ICMPv6Code) answer {
			if v.loopback.Is4() {
				return answer{int(header.ICMPv4ProtocolNumber), []byte{byte(header.ICMPv4DstUnreachable), byte(ipv4)}}
			}
			return answer{int(header.ICMPv6ProtocolNumber), []byte{byte(header.ICMPv6DstUnreachable), byte(ipv6)}}
		}
		prohibited := icmp(header.ICMPv4AdminProhibited, header.ICMPv6Prohibited)
		network := icmp(header.ICMPv4NetUnreachable, header.ICMPv6NetworkUnreachable)
		host := icmp(header.ICMPv4HostUnreachable, header.ICMPv6AddressUnreachable)

		p := startTestProxy(t, &testProxy{noUDP: true})
		device := p.newDevice()
		request := func(protocol int, port uint16) (*stack.PacketBuffer, netip.AddrPort) {
			program, server := netip.AddrPortFrom(v.program.Addr(), 10_000+port), netip.AddrPortFrom(proxiedServers[v.name], port)
			pkt := newPacket(header.UDPProtocolNumber, program, server, []byte("request"))
			if protocol == int(header.TCPProtocolNumber) {
				pkt = newSegment(program, server, header.TCPFlagSyn, 1, 0)
			}
			device.inject(pkt, program, server)
			return device.read(t), server
		}
		for code, want := range map[uint16]answer{1: host, 2: prohibited, 3: network, 4: host, 6: host, 8: network, 99: host} {
			got, server := request(int(header.TCPProtocolNumber), code)
			if start := got.TransportHeader().Slice()[:2]; int(got.TransportProtocolNumber) != want.protocol || !bytes.Equal(start, want.start) {
				t.Errorf("The answer for the code %d has the protocol %d and starts with %v, want %v.", code, got.TransportProtocolNumber, start, want)
			}
			if from := got.Network().SourceAddress(); from != server.Addr() {
				t.Errorf("The answer comes from %s instead of %s.", from, server.Addr())
			}
		}
		if got, _ := request(int(header.TCPProtocolNumber), 5); got.TransportProtocolNumber != header.TCPProtocolNumber ||
			segmentOf(got).Flags() != header.TCPFlagRst|header.TCPFlagAck {
			t.Error("The program does not get to know that the server has refused the connection.")
		}
		// The first datagram waits for the answer of the proxy.
		for range 3 {
			got, _ := request(int(header.UDPProtocolNumber), 443)
			if start := got.TransportHeader().Slice()[:2]; int(got.TransportProtocolNumber) != prohibited.protocol || !bytes.Equal(start, prohibited.start) {
				t.Errorf("The answer to a datagram has the protocol %d and starts with %v, want %v.", got.TransportProtocolNumber, start, prohibited)
			}
		}
	})
}

// TestProxyPing checks that a program does not wait for the answer to an echo request, because no proxy supports them.
func TestProxyPing(t *testing.T) {
	device := startTestProxy(t, &testProxy{}).newDevice()
	program, server := netip.AddrPortFrom(versions[0].program.Addr(), 1), netip.AddrPortFrom(proxiedServers["IPv4"], 1)
	device.inject(newPacket(header.ICMPv4ProtocolNumber, server, program, []byte{byte(header.ICMPv4Echo), 0, 0, 0, 0, 1, 0, 1}), program, server)
	answer := header.ICMPv4(device.read(t).TransportHeader().Slice())
	if answer.Type() != header.ICMPv4DstUnreachable || answer.Code() != header.ICMPv4AdminProhibited {
		t.Errorf("got an answer of the type %d and with the code %d", answer.Type(), answer.Code())
	}
}

func TestProxyUDP(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		p := startTestProxy(t, &testProxy{password: "secret"})
		programs := p.newPrograms()
		for i := range 2 {
			program, err := gonet.DialUDP(programs, nil, nil, protocolOf(v.program.Addr()))
			if err != nil {
				t.Fatal(err)
			}
			defer program.Close()
			program.SetDeadline(time.Now().Add(testTimeout))
			buffer := make([]byte, 1<<16)
			for _, server := range []netip.AddrPort{
				netip.AddrPortFrom(proxiedServers[v.name], 443), netip.AddrPortFrom(proxiedServers[v.name], 53),
				netip.AddrPortFrom(proxiedServers[v.name].Next(), 443),
			} {
				for _, size := range []int{0, 1, 1200, testMTU, 65507 - 22} { // The header for the proxy has up to 22 bytes.
					request := make([]byte, size)
					rand.Read(request)
					if _, err := program.WriteTo(request, net.UDPAddrFromAddrPort(server)); err != nil {
						t.Fatal(err)
					}
					n, from, err := program.ReadFrom(buffer)
					if err != nil {
						t.Fatalf("%v, %d bytes: %v", server, size, err)
					}
					if !bytes.Equal(buffer[:n], request) || from.String() != server.String() {
						t.Errorf("The program has received %d other bytes from %v instead of %d from %v.", n, from, size, server)
					}
				}
			}
			// All servers see the same address of the program, which has a single association therefore.
			if all, _ := p.associations(); all != i+1 {
				t.Errorf("The proxy has %d associations for %d sockets.", all, i+1)
			}
		}
	})
}

// TestProxyUDPQueue sends several datagrams before the association exists.
func TestProxyUDPQueue(t *testing.T) {
	v, p := versions[0], startTestProxy(t, &testProxy{})
	device := p.newDevice()
	program, server := netip.AddrPortFrom(v.program.Addr(), 1234), netip.AddrPortFrom(proxiedServers[v.name], 443)
	const count = 5
	for i := range count {
		device.inject(newPacket(header.UDPProtocolNumber, program, server, []byte{byte(i)}), program, server)
	}
	for i := range count {
		if got := device.read(t).Data().AsRange().ToSlice(); !bytes.Equal(got, []byte{byte(i)}) {
			t.Errorf("got the datagram %v, want that with the number %d", got, i)
		}
	}
}

// TestAssociationEnd checks that both sides can end an association.
func TestAssociationEnd(t *testing.T) {
	v, p := versions[0], startTestProxy(t, &testProxy{})
	s, err := newStack(testDevice{channel.New(queueSize, testMTU, "")}, p.config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stack.Close)
	f := newFlows(s)
	from, to := flow{header.UDPProtocolNumber, netip.AddrPortFrom(v.program.Addr(), 1234)}, netip.AddrPortFrom(proxiedServers[v.name], 443)
	start := func(count int) {
		t.Helper()
		if err := f.sendToProxy(from, to, []byte("data")); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool {
			all, _ := p.associations()
			return all == count
		})
	}
	// closed waits until there is no association any more.
	closed := func() {
		t.Helper()
		waitFor(t, func() bool { return f.associations.Len() == 0 })
	}
	start(1)
	p.mu.Lock()
	p.controls[0].Close()
	p.mu.Unlock()
	closed()
	start(2)
	f.associations.Close()
	waitFor(t, func() bool {
		_, ended := p.associations()
		return ended == 2
	})
	closed()
}

// recordLog collects the messages of a test.
func recordLog(t *testing.T) *lockedBuffer {
	t.Helper()
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	log := &lockedBuffer{}
	slog.SetDefault(slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return log
}

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// TestProxyWarnings checks that the user gets to know about a problem with the proxy, but only once.
func TestProxyWarnings(t *testing.T) {
	log := recordLog(t)
	p := startTestProxy(t, &testProxy{password: "secret", noUDP: true})
	programs := p.newPrograms()
	v := versions[0]
	server := netip.AddrPortFrom(proxiedServers[v.name], 443)
	expect := func(warnings int, text string) {
		t.Helper()
		if got := strings.Count(log.String(), "level=WARN"); got != warnings || !strings.Contains(log.String(), text) {
			t.Errorf("There are %d warnings instead of %d, or none with the text %q:\n%s", got, warnings, text, log)
		}
	}
	try := func(server netip.AddrPort, possible bool) {
		t.Helper()
		if _, err := dialTCP(t, programs, server); (err == nil) != possible {
			t.Fatalf("got the error %v for %v", err, server)
		}
	}
	try(server, true)
	try(netip.AddrPortFrom(server.Addr(), 4), false) // This concerns only a single server.
	expect(0, "")
	p.changePassword("other")
	try(server, false)
	try(server, false)
	expect(1, "does not accept this username with this password")
	p.changePassword("secret")
	try(server, true)
	p.changePassword("other")
	try(server, false)
	expect(2, "")

	p.changePassword("secret")
	program := dialUDP(t, programs, server)
	program.Write([]byte("no query"))
	waitFor(t, func() bool { return strings.Contains(log.String(), "does not support UDP") })
	expect(2, "")
	program = dialUDP(t, programs, netip.AddrPortFrom(server.Addr(), dnsPort))
	program.Write([]byte("query"))
	waitFor(t, func() bool { return strings.Contains(log.String(), "prefix tcp://") })
	expect(3, "")
	for _, secret := range []string{"alice", "secret"} {
		if strings.Contains(log.String(), secret) {
			t.Errorf("The log contains %q:\n%s", secret, log)
		}
	}
}
