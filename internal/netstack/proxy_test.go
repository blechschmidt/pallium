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
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/blechschmidt/pallium/internal/proxy"
	"github.com/blechschmidt/pallium/internal/relay"
)

// testProxy is a SOCKS 5 proxy that plays the role of all servers: they send back what they receive. If the port of a server
// is less than 100, it is the code with which the proxy rejects the connection.
type testProxy struct {
	t       *testing.T
	address netip.AddrPort
	// refusal is the code with which the proxy refuses to pass on datagrams, unless it is zero.
	refusal byte
	// associationDelay and datagramDelay are the times that the proxy needs for an association and for each datagram.
	associationDelay, datagramDelay time.Duration
	// announced is the address at which the proxy claims to receive datagrams. By default, it does not know its address. The
	// proxy itself uses a loopback address of the same version.
	announced netip.Addr

	mu sync.Mutex // protects the following fields
	// password is that of the user "alice". If it is empty, everybody can use the proxy.
	password string
	// servers contains the destinations of the connections.
	servers []netip.AddrPort
	// controls contains the connections of the associations, and ended the number of those that the client has closed.
	controls []net.Conn
	ended    int
	// passed is the number of datagrams that the proxy has passed on.
	passed int
}

// closing is the refusal of a proxy that closes the connection instead of answering.
const closing = 0xff

func startTestProxy(t *testing.T, p *testProxy) *testProxy {
	t.Helper()
	address := "127.0.0.1:0"
	if !p.announced.IsValid() {
		p.announced = netip.IPv4Unspecified()
	} else if p.announced.Is6() {
		address = "[::1]:0"
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Skipf("cannot use the address %s: %v", address, err)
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
	size := map[byte]int{1: 6, 4: 18}[request[3]]
	if size == 0 {
		return // The client does not need the proxy any more.
	}
	server := parseTestAddress(read(size))
	switch {
	case request[1] == 3 && p.refusal == closing:
	case request[1] == 3 && p.refusal != 0:
		conn.Write([]byte{5, p.refusal, 0, 1, 0, 0, 0, 0, 0, 0})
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
	time.Sleep(p.associationDelay)
	relay, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.address.Addr(), 0)))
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
			time.Sleep(p.datagramDelay)
			if _, err := relay.WriteToUDPAddrPort(buffer[:size], client); err != nil {
				return // The client has already closed the connection.
			}
			p.mu.Lock()
			p.passed++
			p.mu.Unlock()
		}
	}()
	p.mu.Lock()
	p.controls = append(p.controls, conn)
	p.mu.Unlock()
	port := relay.LocalAddr().(*net.UDPAddr).Port
	kind := byte(1)
	if p.announced.Is6() {
		kind = 4
	}
	conn.Write(binary.BigEndian.AppendUint16(append([]byte{5, 0, 0, kind}, p.announced.AsSlice()...), uint16(port)))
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

		p := startTestProxy(t, &testProxy{refusal: 7})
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
		for _, refusal := range []byte{7, 2, 1, closing} {
			device = startTestProxy(t, &testProxy{refusal: refusal}).newDevice()
			for range 3 {
				got, _ := request(int(header.UDPProtocolNumber), 443)
				if start := got.TransportHeader().Slice()[:2]; int(got.TransportProtocolNumber) != prohibited.protocol || !bytes.Equal(start, prohibited.start) {
					t.Errorf("The answer to a datagram has the protocol %d and starts with %v, want %v (refusal %d).",
						got.TransportProtocolNumber, start, prohibited, refusal)
				}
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
	for name, announced := range map[string]netip.Addr{
		"usual": {},
		// The kernel does not know which interface leads to a link-local address. The proxy also receives the datagrams at its
		// own address.
		"unreachable": netip.MustParseAddr("fe80::1"),
	} {
		t.Run(name, func(t *testing.T) {
			v, p := versions[0], startTestProxy(t, &testProxy{announced: announced})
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
		})
	}
}

// TestWaitingDatagrams checks that programs cannot use much memory while a proxy does not answer.
func TestWaitingDatagrams(t *testing.T) {
	for _, size := range []int{0, 1000} {
		a := &association{deliveries: &deliveries{}}
		for range maxWaiting {
			if err := a.send(datagram{testQuery, make([]byte, size)}); err != nil {
				t.Fatal(err)
			}
		}
		if got, want := len(a.waiting), maxWaiting/(size+64); got != want {
			t.Errorf("%d datagrams with %d bytes are waiting, want %d", got, size, want)
		}
	}
}

// TestForeignDatagram checks that only the proxy can send something to a program, even before its association exists.
func TestForeignDatagram(t *testing.T) {
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	var sockets [2]*net.UDPConn // that of the proxy and that of somebody else
	for i := range sockets {
		if sockets[i], err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		defer sockets[i].Close()
	}
	p := &testProxy{t: t, address: control.Addr().(*net.TCPAddr).AddrPort()}
	device := testDevice{channel.New(queueSize, testMTU, "")}
	s, err := newStack(device, p.config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stack.Close)
	f := newFlows(s)
	if err := f.sendToProxy(testFlow, testQuery, []byte("query")); err != nil {
		t.Fatal(err)
	}
	conn, err := control.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	flow, err := f.associations.Get(testFlow, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), flow.Conn.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	send := func(from *net.UDPConn, text string) {
		t.Helper()
		if _, err := from.WriteToUDPAddrPort(proxy.AppendDatagram(nil, testQuery, []byte(text)), client); err != nil {
			t.Fatal(err)
		}
	}
	send(sockets[1], "foreign")
	time.Sleep(20 * time.Millisecond)
	io.ReadFull(conn, make([]byte, 3))
	conn.Write([]byte{5, 0})
	io.ReadFull(conn, make([]byte, 10))
	conn.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 0, 0, 0, 0}, sockets[0].LocalAddr().(*net.UDPAddr).AddrPort().Port()))
	sockets[0].SetReadDeadline(time.Now().Add(testTimeout))
	if _, _, err := sockets[0].ReadFromUDPAddrPort(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	send(sockets[0], "answer")
	if got := string(device.read(t).Data().AsRange().ToSlice()); got != "answer" {
		t.Errorf("The program has got the datagram %q.", got)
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

// TestCancelledAssociation checks that the user gets no message if a program does not need an association any more before it
// exists.
func TestCancelledAssociation(t *testing.T) {
	log := recordLog(t)
	silent, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	f := newTestFlows(t, &testProxy{address: silent.Addr().(*net.TCPAddr).AddrPort()})
	if err := f.sendToProxy(testFlow, testQuery, []byte("query")); err != nil {
		t.Fatal(err)
	}
	conn, err := silent.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	f.associations.Close()
	waitFor(t, func() bool {
		f.deliveries.mu.Lock()
		defer f.deliveries.mu.Unlock()
		return f.deliveries.pending == 0
	})
	time.Sleep(20 * time.Millisecond)
	if strings.Contains(log.String(), "level=WARN") {
		t.Errorf("got the messages\n%s", log)
	}
}

// testFlow is the socket of a program that sends testQuery.
var (
	testFlow  = flow{header.UDPProtocolNumber, netip.AddrPortFrom(versions[0].program.Addr(), 1234)}
	testQuery = netip.AddrPortFrom(proxiedServers["IPv4"], dnsPort)
)

// newTestFlows returns flows that use a proxy, but no device. They end before the proxy does. Otherwise, an attempt to connect to it could
// fail during a later test, whose log would then contain the message.
func newTestFlows(t *testing.T, p *testProxy) *flows {
	t.Helper()
	p.t = t
	s, err := newStack(testDevice{channel.New(queueSize, testMTU, "")}, p.config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stack.Close)
	f := newFlows(s)
	t.Cleanup(f.associations.Close)
	return f
}

// TestLateQuery checks that the user also gets to know about a query that a program sends when its association has already
// failed.
func TestLateQuery(t *testing.T) {
	log := recordLog(t)
	f := newTestFlows(t, startTestProxy(t, &testProxy{}))
	_, err := f.associations.Get(testFlow, func() (*association, error) {
		a, err := f.associate(testFlow)
		if err == nil {
			_, _, reason := proxy.Server{Protocol: proxy.SOCKS5, NoUDP: true}.Associate(t.Context(), nil)
			a.fail(reason)
		}
		return a, err
	}, func(flow *relay.Flow[*association]) error { return f.receiveFromProxy(testFlow, flow) })
	if err != nil {
		t.Fatal(err)
	}
	if err := f.sendToProxy(testFlow, netip.AddrPortFrom(testQuery.Addr(), 443), nil); err == nil {
		t.Error("no error for a datagram")
	}
	if strings.Contains(log.String(), "level=WARN") {
		t.Errorf("got a warning for a datagram that is not a query:\n%s", log)
	}
	if err := f.sendToProxy(testFlow, testQuery, nil); err == nil || !strings.Contains(log.String(), "prefix tcp://") {
		t.Errorf("got the error %v and the messages\n%s", err, log)
	}
}

// TestProxySenders checks that a program only gets datagrams with an address of its own IP version.
func TestProxySenders(t *testing.T) {
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	datagrams, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer datagrams.Close()
	go func() {
		for {
			conn, err := control.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			io.ReadFull(conn, make([]byte, 3))
			conn.Write([]byte{5, 0})
			io.ReadFull(conn, make([]byte, 10))
			conn.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 0, 0, 0, 0}, datagrams.LocalAddr().(*net.UDPAddr).AddrPort().Port()))
		}
	}()
	forEachVersion(t, func(t *testing.T, v version) {
		device := (&testProxy{t: t, address: control.Addr().(*net.TCPAddr).AddrPort()}).newDevice()
		program, server := netip.AddrPortFrom(v.program.Addr(), 1234), netip.AddrPortFrom(proxiedServers[v.name], 443)
		device.inject(newPacket(header.UDPProtocolNumber, program, server, []byte("request")), program, server)
		datagrams.SetDeadline(time.Now().Add(testTimeout))
		_, client, err := datagrams.ReadFromUDPAddrPort(make([]byte, 100))
		if err != nil {
			t.Fatal(err)
		}
		// The first bytes of the IPv6 address are those of 127.0.0.1.
		for _, address := range []string{"[7f00:1::1]:443", "127.0.0.1:443", "[2001:db8:1::99]:443", "198.51.100.99:443", server.String()} {
			datagrams.WriteToUDPAddrPort(proxy.AppendDatagram(nil, netip.MustParseAddrPort(address), []byte(address)), client)
		}
		var got []string
		for last := ""; last != server.String(); got = append(got, last) {
			last = string(device.read(t).Data().AsRange().ToSlice())
		}
		want := []string{"198.51.100.99:443", server.String()}
		if !v.loopback.Is4() {
			want = []string{"[7f00:1::1]:443", "[2001:db8:1::99]:443", server.String()}
		}
		if !slices.Equal(got, want) {
			t.Errorf("The program has got datagrams from %q, want %q.", got, want)
		}
	})
}

// TestDeliveries checks how long the associations have to exist after the end of the programs.
func TestDeliveries(t *testing.T) {
	for name, test := range map[string]struct {
		use  func(d *deliveries)
		want time.Duration
	}{
		"unused":   {func(*deliveries) {}, 0},
		"datagram": {func(d *deliveries) { d.note() }, settlingTime},
		"waiting datagram": {func(d *deliveries) {
			d.begin()
			d.note()
			time.AfterFunc(time.Second, func() {
				d.note()
				d.end()
			})
		}, time.Second + settlingTime},
		"failed association": {func(d *deliveries) {
			d.begin()
			d.note()
			time.AfterFunc(time.Second, d.end)
		}, time.Second},
		"silent proxy": {func(d *deliveries) {
			d.begin()
			d.note()
		}, associationPatience},
		"silent proxy without a recent datagram": {func(d *deliveries) {
			d.begin()
			d.note()
			time.Sleep(time.Hour)
		}, 0},
		"one of two associations": {func(d *deliveries) {
			d.begin()
			d.begin()
			d.note()
			d.end()
		}, associationPatience},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &deliveries{}
				test.use(d)
				start := time.Now()
				for !d.complete() && time.Since(start) < time.Minute {
					time.Sleep(time.Millisecond)
				}
				// If two timers end at the same time, their order is not defined.
				if got := time.Since(start); got < test.want || got > test.want+time.Millisecond {
					t.Errorf("this takes %v, want %v", got, test.want)
				}
			})
		})
	}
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
	p := startTestProxy(t, &testProxy{password: "secret", refusal: 7})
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
	try(server, true) // This does not mean that the proxy supports UDP.
	failures := strings.Count(log.String(), "cannot send")
	program.Write([]byte("query"))
	waitFor(t, func() bool { return strings.Count(log.String(), "cannot send") > failures })
	time.Sleep(20 * time.Millisecond)
	expect(3, "")
	for _, secret := range []string{"alice", "secret"} {
		if strings.Contains(log.String(), secret) {
			t.Errorf("The log contains %q:\n%s", secret, log)
		}
	}
}
