package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/blechschmidt/pallium/internal/reexec"
)

// hangVariable is an environment variable that makes a new process hang.
const hangVariable = "PALLIUM_TEST_HANG"

func TestMain(m *testing.M) {
	if os.Getenv(hangVariable) != "" {
		time.Sleep(time.Minute)
	}
	reexec.Init()
	os.Exit(m.Run())
}

const (
	// testTimeout is much more than anything takes, even if the machine is busy with other tests. In an emulated machine with
	// the race detector, some tests need more than a minute for their data.
	testTimeout = 3 * time.Minute
	testMTU     = 1500
	queueSize   = 1024
)

// version contains the addresses of a test for one IP version. The stack passes connections to the port for DNS on to
// the address in the configuration, which is the only way to a server on the loopback interface.
type version struct {
	name           string
	loopback       netip.Addr
	stack, program netip.Prefix
	unavailable    netip.Addr // in the same network
}

var versions = []version{
	{
		"IPv4", netip.MustParseAddr("127.0.0.1"), netip.MustParsePrefix("192.0.2.1/28"),
		netip.MustParsePrefix("192.0.2.2/28"), netip.MustParseAddr("192.0.2.5"),
	},
	{
		"IPv6", netip.MustParseAddr("::1"), netip.MustParsePrefix("2001:db8::1/64"),
		netip.MustParsePrefix("2001:db8::2/64"), netip.MustParseAddr("2001:db8::5"),
	},
}

// forEachVersion runs a test for IPv4 and IPv6, if the system has a loopback address of that version.
func forEachVersion(t *testing.T, test func(*testing.T, version)) {
	for _, v := range versions {
		t.Run(v.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", net.JoinHostPort(v.loopback.String(), "0"))
			if err != nil {
				t.Skip(err)
			}
			listener.Close()
			test(t, v)
		})
	}
}

// server returns the address at which the programs reach the server of a test.
func (v version) server() netip.AddrPort { return netip.AddrPortFrom(v.stack.Addr(), dnsPort) }

// newConfig returns the configuration of a stack with the given DNS server.
func newConfig(server netip.AddrPort) Config {
	config := Config{MTU: testMTU, DNS: server}
	for _, v := range versions {
		config.Addresses = append(config.Addresses, v.stack)
	}
	return config
}

// newDevices returns both ends of a connection that transfers packets like a TUN device.
func newDevices(t *testing.T) (inner, outer *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	inner, outer = os.NewFile(uintptr(fds[0]), "inner"), os.NewFile(uintptr(fds[1]), "outer")
	t.Cleanup(func() {
		inner.Close()
		outer.Close()
	})
	return inner, outer
}

// newPrograms starts a stack with the given DNS server, and returns the one of the programs that use it, which takes the
// place of their kernel.
func newPrograms(t *testing.T, server netip.AddrPort) *stack.Stack {
	t.Helper()
	inner, outer := newDevices(t)
	s, err := serve(outer, newConfig(server))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stack.stack.Close)
	return newProgramsAt(t, inner)
}

// newProgramsAt returns a stack for programs that use a device.
func newProgramsAt(t *testing.T, file *os.File) *stack.Stack {
	t.Helper()
	link, err := newDevice(file, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	programs := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	t.Cleanup(programs.Close)
	if err := programs.CreateNIC(nic, link); err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		address := tcpip.ProtocolAddress{Protocol: protocolOf(v.program.Addr()), AddressWithPrefix: v.program}
		if err := programs.AddProtocolAddress(nic, address, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
		programs.AddRoute(tcpip.Route{Destination: netip.PrefixFrom(v.program.Addr(), 0).Masked(), NIC: nic})
	}
	go link.receive()
	return programs
}

func fullAddress(address netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: nic, Addr: address.Addr(), Port: address.Port()}
}

func dialTCP(t *testing.T, programs *stack.Stack, server netip.AddrPort) (*gonet.TCPConn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, programs, fullAddress(server), protocolOf(server.Addr()))
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(testTimeout))
	t.Cleanup(func() { conn.Close() })
	return conn, nil
}

// connect connects a program with a server and returns both ends.
func (v version) connect(t *testing.T) (program *gonet.TCPConn, server *net.TCPConn) {
	t.Helper()
	_, program, server = v.connectPrograms(t)
	return program, server
}

// connectPrograms does the same. The options are for the kernel of the program, which is the first result.
func (v version) connectPrograms(t *testing.T, options ...tcpip.SettableTransportProtocolOption) (
	programs *stack.Stack, program *gonet.TCPConn, server *net.TCPConn,
) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(v.loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(testTimeout))
	programs = newPrograms(t, listener.Addr().(*net.TCPAddr).AddrPort())
	for _, option := range options {
		if err := programs.SetTransportProtocolOption(tcp.ProtocolNumber, option); err != nil {
			t.Fatal(err)
		}
	}
	if program, err = dialTCP(t, programs, v.server()); err != nil {
		t.Fatal(err)
	}
	if server, err = listener.AcceptTCP(); err != nil {
		t.Fatal(err)
	}
	server.SetDeadline(time.Now().Add(testTimeout))
	t.Cleanup(func() { server.Close() })
	return programs, program, server
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(testTimeout); !condition(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("This takes too long.")
		}
	}
}

func TestTCP(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		program, server := v.connect(t)
		if address := program.RemoteAddr().String(); address != v.server().String() {
			t.Errorf("The program is connected with %s instead of %s.", address, v.server())
		}
		// Both sides send at the same time, and more than fits into the buffers.
		type result struct {
			sum [sha256.Size]byte
			err error
		}
		exchange := func(conn interface {
			io.ReadWriter
			CloseWrite() error
		}, data []byte) <-chan result {
			results := make(chan result, 1)
			go func() {
				if _, err := io.Copy(conn, bytes.NewReader(data)); err != nil {
					t.Error(err)
				}
				if err := conn.CloseWrite(); err != nil {
					t.Error(err)
				}
			}()
			go func() {
				hash := sha256.New()
				_, err := io.Copy(hash, conn)
				results <- result{[sha256.Size]byte(hash.Sum(nil)), err}
			}()
			return results
		}
		request, response := make([]byte, 9<<20), make([]byte, 11<<20)
		rand.Read(request)
		rand.Read(response)
		atProgram, atServer := exchange(program, request), exchange(server, response)
		if got := <-atServer; got.err != nil || got.sum != sha256.Sum256(request) {
			t.Error("The server has not received what the program has sent:", got.err)
		}
		if got := <-atProgram; got.err != nil || got.sum != sha256.Sum256(response) {
			t.Error("The program has not received what the server has sent:", got.err)
		}
	})
}

// TestTCPHalfClose makes sure that a server can answer after it has received everything.
func TestTCPHalfClose(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		program, server := v.connect(t)
		if _, err := program.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		if err := program.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if request, err := io.ReadAll(server); err != nil || string(request) != "request" {
			t.Fatalf("The server has received %q: %v", request, err)
		}
		if _, err := server.Write([]byte("response")); err != nil {
			t.Fatal(err)
		}
		server.Close()
		if response, err := io.ReadAll(program); err != nil || string(response) != "response" {
			t.Errorf("The program has received %q: %v", response, err)
		}
	})
}

// expectReset checks the reason for the end of a connection.
func expectReset(t *testing.T, name string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "reset") {
		t.Fatalf("The %s does not notice the reset: %v", name, err)
	}
}

func TestTCPReset(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		t.Run("by server", func(t *testing.T) {
			program, server := v.connect(t)
			reset(server)
			_, err := program.Read(make([]byte, 1))
			expectReset(t, "program", err)
		})
		t.Run("by program", func(t *testing.T) {
			program, server := v.connect(t)
			// Unread data at the end is the reason for a reset.
			if _, err := server.Write([]byte("unread")); err != nil {
				t.Fatal(err)
			}
			if _, err := program.Read(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			program.Close()
			_, err := server.Read(make([]byte, 1))
			expectReset(t, "server", err)
		})
	})
}

// reset ends a connection with an error for the other side.
func reset(conn *net.TCPConn) {
	conn.SetLinger(0)
	conn.Close()
}

// sendUntilError sends data all the time. The channel gets the error.
func sendUntilError(conn net.Conn) <-chan error {
	result := make(chan error, 1)
	go func() {
		for data := make([]byte, 1000); ; {
			if _, err := conn.Write(data); err != nil {
				result <- err
				return
			}
		}
	}()
	return result
}

// TestTCPResetWhileSending makes sure that an interruption never looks like the end of the data. Whether the direction to
// the program or the one to the server is the first one to notice it depends on chance.
func TestTCPResetWhileSending(t *testing.T) {
	const attempts = 100
	v := versions[0]
	t.Run("by server", func(t *testing.T) {
		for range attempts {
			program, server := v.connect(t)
			result := sendUntilError(program)
			if _, err := io.ReadFull(server, make([]byte, 10_000)); err != nil {
				t.Fatal(err)
			}
			reset(server)
			expectReset(t, "program", <-result) // After the regular end of the stream, there would be another error.
		}
	})
	t.Run("by program", func(t *testing.T) {
		for range attempts {
			programs, program, server := v.connectPrograms(t)
			result := sendUntilError(server)
			if _, err := io.ReadFull(program, make([]byte, 10_000)); err != nil {
				t.Fatal(err)
			}
			kernel := onlyEndpoint(t, programs)
			waitFor(t, func() bool { return unread(t, kernel) > 0 }) // Without such data, this would be a regular end.
			program.Close()
			expectReset(t, "server", <-result)
		}
	})
}

// TestTCPResetAfterEnd interrupts connections after one direction has ended regularly. The other side has to notice it,
// although it does not send anything.
func TestTCPResetAfterEnd(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		t.Run("by server", func(t *testing.T) {
			programs, program, server := v.connectPrograms(t)
			server.CloseWrite()
			if _, err := io.ReadAll(program); err != nil {
				t.Fatal(err)
			}
			endpoint := onlyEndpoint(t, programs)
			if state := tcp.EndpointState(endpoint.State()); state != tcp.StateCloseWait {
				t.Fatalf("The connection of the program is in the state %v.", state)
			}
			reset(server)
			waitFor(t, func() bool { return tcp.EndpointState(endpoint.State()) == tcp.StateClose })
		})
		t.Run("by program", func(t *testing.T) {
			programs, program, server := v.connectPrograms(t)
			program.CloseWrite()
			if _, err := io.ReadAll(server); err != nil {
				t.Fatal(err)
			}
			if state := stateOf(t, server); state != unix.BPF_TCP_CLOSE_WAIT {
				t.Fatalf("The connection of the server is in the state %d.", state)
			}
			onlyEndpoint(t, programs).Abort()
			waitFor(t, func() bool { return stateOf(t, server) == unix.BPF_TCP_CLOSE })
		})
	})
}

// TestTCPNothingRemains lets connections end in different ways. After that, the stack must not wait for anything.
func TestTCPNothingRemains(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(testTimeout))
	programs := newPrograms(t, listener.Addr().(*net.TCPAddr).AddrPort())
	for name, end := range map[string]func(program *gonet.TCPConn, server *net.TCPConn){
		"by program": func(program *gonet.TCPConn, server *net.TCPConn) {
			program.CloseWrite()
			io.Copy(io.Discard, server)
			server.CloseWrite()
		},
		"by server": func(program *gonet.TCPConn, server *net.TCPConn) {
			server.CloseWrite()
			io.Copy(io.Discard, program)
			program.CloseWrite()
		},
		"by both": func(program *gonet.TCPConn, server *net.TCPConn) {
			server.CloseWrite()
			program.CloseWrite()
		},
		"reset": func(_ *gonet.TCPConn, server *net.TCPConn) { reset(server) },
		"reset after the end of the program": func(program *gonet.TCPConn, server *net.TCPConn) {
			program.CloseWrite()
			io.Copy(io.Discard, server)
			reset(server)
		},
		"reset after the end of the server": func(program *gonet.TCPConn, server *net.TCPConn) {
			server.CloseWrite()
			io.Copy(io.Discard, program)
			reset(server)
		},
	} {
		t.Run(name, func(t *testing.T) {
			before := runtime.NumGoroutine()
			program, err := dialTCP(t, programs, versions[0].server())
			if err != nil {
				t.Fatal(err)
			}
			server, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			end(program, server)
			program.Close()
			server.Close()
			waitFor(t, func() bool { return runtime.NumGoroutine() <= before })
		})
	}
}

// onlyEndpoint returns the TCP connection of a stack with a single one.
func onlyEndpoint(t *testing.T, programs *stack.Stack) *tcp.Endpoint {
	t.Helper()
	for _, endpoint := range programs.RegisteredEndpoints() {
		if connection, ok := endpoint.(*tcp.Endpoint); ok {
			return connection
		}
	}
	t.Fatal("There is no connection.")
	return nil
}

func stateOf(t *testing.T, conn *net.TCPConn) uint8 { return tcpInfo(t, conn).State }

func tcpInfo(t *testing.T, conn *net.TCPConn) (info *unix.TCPInfo) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) { info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// TestTCPEarlyAnswer simulates a server that rejects a request and closes the connection while the program is sending.
func TestTCPEarlyAnswer(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		// The kernel of the program takes only a part of the answer.
		small := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 64 << 10}
		answer := make([]byte, 128<<10)
		rand.Read(answer)
		for range 10 {
			_, program, server := v.connectPrograms(t, &small)
			sendUntilError(program)
			if _, err := io.ReadFull(server, make([]byte, 10_000)); err != nil {
				t.Fatal(err)
			}
			if _, err := server.Write(answer); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return isDelivered(t, server) })
			reset(server)
			time.Sleep(10 * time.Millisecond) // Now, the stack notices the reset.
			if got, _ := io.ReadAll(program); !bytes.Equal(got, answer) {
				t.Fatalf("The program has got %d of %d bytes.", len(got), len(answer))
			}
		}
	})
}

// isDelivered says whether the other side has confirmed the receipt of all data.
func isDelivered(t *testing.T, conn *net.TCPConn) bool {
	t.Helper()
	info := tcpInfo(t, conn)
	return info.Unacked == 0 && info.Notsent_bytes == 0
}

// TestTCPUrgentData makes sure that the program gets urgent data as a part of the stream.
func TestTCPUrgentData(t *testing.T) {
	program, server := versions[0].connect(t)
	raw, err := server.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) {
		err = errors.Join(unix.Sendto(int(fd), []byte("urgent!"), unix.MSG_OOB, nil), unix.Sendto(int(fd), []byte("more"), 0, nil))
	})
	if err != nil {
		t.Fatal(err)
	}
	server.CloseWrite()
	if got, err := io.ReadAll(program); err != nil || string(got) != "urgent!more" {
		t.Errorf("The program has got %q (%v).", got, err)
	}
}

func TestTCPRefused(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		for name, to := range map[string]netip.AddrPort{
			"by server": v.server(), "other port": netip.AddrPortFrom(v.stack.Addr(), dnsPort+1),
		} {
			t.Run(name, func(t *testing.T) {
				server := unusedPort(t, "tcp", v.loopback)
				programs := newPrograms(t, server)
				for range 3 {
					_, err := v.dialAgain(t, programs, to)
					if err == nil || !strings.Contains(err.Error(), "refused") {
						t.Fatal("The program does not notice that nobody uses the port:", err)
					}
				}
				// Programs regard some ICMP messages as a refusal as well, but a computer sends a reset.
				device, program := newTestDevice(t, server), netip.AddrPortFrom(v.program.Addr(), 1234)
				device.inject(newSegment(program, to, header.TCPFlagSyn, 1, 0), program, to)
				answer := device.read(t)
				if answer.TransportProtocolNumber != header.TCPProtocolNumber {
					t.Fatalf("The answer has the protocol %d.", answer.TransportProtocolNumber)
				}
				segment := segmentOf(answer)
				if want := header.TCPFlagRst | header.TCPFlagAck; segment.Flags() != want || segment.SourcePort() != to.Port() {
					t.Errorf("The answer comes from the port %d and has the flags %v, want %d and %v.",
						segment.SourcePort(), segment.Flags(), to.Port(), want)
				}
			})
		}
	})
}

// TestTCPAttempts processes the first packets of connections.
func TestTCPAttempts(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(v.loopback, 0)))
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		listener.SetDeadline(time.Now().Add(testTimeout))
		device := newTestDevice(t, listener.Addr().(*net.TCPAddr).AddrPort())
		program := netip.AddrPortFrom(v.program.Addr(), 1234)
		const syn, ack, fin, reset = flagSyn, flagAck, header.TCPFlagFin, flagReset
		send := func(flags header.TCPFlags, sequence uint32) {
			device.inject(newSegment(program, v.server(), flags, sequence, 0), program, v.server())
		}
		// Only the last two ask for a connection. The program repeats the first one if the server does not answer in time.
		for _, flags := range []header.TCPFlags{reset, fin, fin | syn, syn, syn} {
			send(flags, 1)
		}
		server, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		listener.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := listener.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("There is a second connection (%v).", err)
		}
		var answer header.TCP
		for _, want := range []header.TCPFlags{reset | ack, reset | ack, syn | ack} { // Nobody answers a reset.
			answer = segmentOf(device.read(t))
			if answer.Flags() != want {
				t.Fatalf("The stack has answered with the flags %v, want %v.", answer.Flags(), want)
			}
		}
		send(reset, answer.AckNumber()) // The program does not wait any more.
		server.SetDeadline(time.Now().Add(testTimeout))
		if _, err := server.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "reset") {
			t.Error("The server does not notice that the program has given up:", err)
		}
	})
}

func TestTCPAttemptLimit(t *testing.T) {
	c := newConnections(&netStack{})
	program := func(port int) (request connectionRequest) {
		request.id.Remote = netip.AddrPortFrom(versions[0].program.Addr(), uint16(port))
		return request
	}
	for i := range maxAttempts {
		if !c.begin(program(i)) {
			t.Fatalf("The attempt %d is not permitted.", i)
		}
	}
	if c.begin(program(maxAttempts)) {
		t.Error("The number of attempts is not limited.")
	}
	c.end(program(0).id)
	if c.begin(program(1)) {
		t.Error("The same attempt has begun twice.")
	}
	if !c.begin(program(0)) {
		t.Error("There is no further attempt after the end of another one.")
	}
}

// segmentOf returns the part of a packet that belongs to TCP.
func segmentOf(pkt *stack.PacketBuffer) header.TCP {
	return slices.Concat(pkt.TransportHeader().Slice(), pkt.Data().AsRange().ToSlice())
}

// newSegment returns a packet of a connection without the header of the Internet Protocol.
func newSegment(from, to netip.AddrPort, flags header.TCPFlags, sequence, acknowledgment uint32) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: header.IPv6MinimumSize + header.TCPMinimumSize})
	pkt.TransportProtocolNumber = header.TCPProtocolNumber
	segment := header.TCP(pkt.TransportHeader().Push(header.TCPMinimumSize))
	segment.Encode(&header.TCPFields{
		SrcPort: from.Port(), DstPort: to.Port(), SeqNum: sequence, AckNum: acknowledgment,
		DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 1 << 15,
	})
	sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, from.Addr(), to.Addr(), header.TCPMinimumSize)
	segment.SetChecksum(^segment.CalculateChecksum(sum))
	return pkt
}

// testDevice replaces the network interface of the programs, so that a test can process single packets.
type testDevice struct{ *channel.Endpoint }

// newTestDevice starts a stack with the given DNS server.
func newTestDevice(t *testing.T, server netip.AddrPort) testDevice {
	t.Helper()
	device := testDevice{channel.New(queueSize, testMTU, "")}
	s, err := newStack(device, newConfig(server))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stack.Close)
	return device
}

// inject sends a packet of a program after adding the header of the Internet Protocol.
func (d testDevice) inject(pkt *stack.PacketBuffer, from, to netip.AddrPort) {
	d.InjectInbound(protocolOf(from.Addr()), fromProgram(pkt, from, to))
}

// fromProgram adds the header of the Internet Protocol to a packet, which then looks like that of a device.
func fromProgram(pkt *stack.PacketBuffer, from, to netip.AddrPort) *stack.PacketBuffer {
	addNetworkHeader(pkt, from.Addr(), to.Addr())
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: pkt.ToBuffer()})
}

// read returns the next packet to a program.
func (d testDevice) read(t *testing.T) *stack.PacketBuffer {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	pkt := d.ReadContext(ctx)
	if pkt == nil {
		t.Fatal("The program does not get an answer.")
	}
	return pkt
}

// dialAgain connects a program with a server. The program always uses the same port.
func (v version) dialAgain(t *testing.T, programs *stack.Stack, server netip.AddrPort) (conn *gonet.TCPConn, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	local := fullAddress(netip.AddrPortFrom(v.program.Addr(), 1234))
	waitFor(t, func() bool {
		conn, err = gonet.DialTCPWithBind(ctx, programs, local, fullAddress(server), protocolOf(server.Addr()))
		return err == nil || !strings.Contains(err.Error(), "port is in use") // It takes a moment to become free.
	})
	return conn, err
}

// unusedPort returns an address at which no server listens. Nobody else can use the port during the test, because it is
// that of a connected socket, which only accepts packets from the other end.
func unusedPort(t *testing.T, network string, address netip.Addr) netip.AddrPort {
	t.Helper()
	other := netip.AddrPortFrom(address, 1).String()
	if network == "tcp" {
		listener, err := net.Listen(network, net.JoinHostPort(address.String(), "0"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		other = listener.Addr().String()
	}
	conn, err := net.Dial(network, other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return netip.MustParseAddrPort(conn.LocalAddr().String())
}

// TestTCPSamePort makes sure that a program can use the port of its last connection again immediately.
func TestTCPSamePort(t *testing.T) {
	const want = "response"
	for name, test := range map[string]struct {
		serve func(net.Conn)
		end   func(*testing.T, *stack.Stack, *gonet.TCPConn)
	}{
		"ended by server": {func(net.Conn) {}, func(t *testing.T, _ *stack.Stack, conn *gonet.TCPConn) {
			if rest, err := io.ReadAll(conn); err != nil || len(rest) != 0 {
				t.Errorf("The response continues with %q (%v).", rest, err)
			}
			conn.Close()
		}},
		"interrupted by program": {
			func(conn net.Conn) { io.Copy(io.Discard, conn) },
			func(t *testing.T, programs *stack.Stack, _ *gonet.TCPConn) { onlyEndpoint(t, programs).Abort() },
		},
	} {
		t.Run(name, func(t *testing.T) {
			forEachVersion(t, func(t *testing.T, v version) {
				listener, err := net.Listen("tcp", net.JoinHostPort(v.loopback.String(), "0"))
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				go func() {
					for {
						conn, err := listener.Accept()
						if err != nil {
							return
						}
						go func() {
							defer conn.Close()
							io.WriteString(conn, want)
							test.serve(conn)
						}()
					}
				}()
				programs := newPrograms(t, listener.Addr().(*net.TCPAddr).AddrPort())
				for i := range 20 {
					conn, err := v.dialAgain(t, programs, v.server())
					if err != nil {
						t.Fatalf("The connection %d is not possible: %v", i+1, err)
					}
					conn.SetDeadline(time.Now().Add(testTimeout))
					response := make([]byte, len(want))
					if _, err := io.ReadFull(conn, response); err != nil || string(response) != want {
						t.Errorf("got %q: %v", response, err)
					}
					test.end(t, programs, conn)
				}
			})
		})
	}
}

func dialUDP(t *testing.T, programs *stack.Stack, server netip.AddrPort) *gonet.UDPConn {
	t.Helper()
	remote := fullAddress(server)
	conn, err := gonet.DialUDP(programs, nil, &remote, protocolOf(server.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(testTimeout))
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestUDP(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		server, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(v.loopback, 0)))
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		server.SetDeadline(time.Now().Add(testTimeout))
		programs := newPrograms(t, server.LocalAddr().(*net.UDPAddr).AddrPort())
		senders := make(map[netip.AddrPort]bool)
		for range 2 {
			program := dialUDP(t, programs, v.server())
			// The stacks split up the larger ones. The last part of the third and the fourth one is a single byte.
			for _, size := range []int{0, 1, testMTU - 20 - 8 + 1, testMTU - 40 - 8 - 4 - 8 + 1, 65507} {
				request := make([]byte, size)
				rand.Read(request)
				if _, err := program.Write(request); err != nil {
					t.Fatal(err)
				}
				buffer := make([]byte, 1<<16)
				n, sender, err := server.ReadFromUDPAddrPort(buffer)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(buffer[:n], request) {
					t.Errorf("The server has received %d other bytes instead of %d.", n, size)
				}
				senders[sender] = true
				if _, err := server.WriteToUDPAddrPort(append(buffer[:0], request...), sender); err != nil {
					t.Fatal(err)
				}
				if n, err = program.Read(buffer); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(buffer[:n], request) {
					t.Errorf("The program has received %d other bytes instead of %d.", n, size)
				}
			}
		}
		if len(senders) != 2 {
			t.Errorf("Two sockets have had the external addresses %v.", senders)
		}
	})
}

// TestUDPInvalid makes sure that nobody gets damaged datagrams.
func TestUDPInvalid(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		server, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(v.loopback, 0)))
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		server.SetDeadline(time.Now().Add(testTimeout))
		device := newTestDevice(t, server.LocalAddr().(*net.UDPAddr).AddrPort())
		program := netip.AddrPortFrom(v.program.Addr(), 1234)
		for _, test := range []struct {
			name   string
			change func(header.UDP)
		}{
			{"wrong checksum", func(udp header.UDP) { udp.SetChecksum(udp.Checksum() + 1) }},
			{"wrong length", func(udp header.UDP) { udp.SetLength(udp.Length() + 1) }},
			{"valid", func(header.UDP) {}},
		} {
			pkt := newPacket(header.UDPProtocolNumber, program, v.server(), []byte(test.name))
			test.change(header.UDP(pkt.TransportHeader().Slice()))
			device.inject(pkt, program, v.server())
		}
		buffer := make([]byte, testMTU)
		if n, err := server.Read(buffer); err != nil || string(buffer[:n]) != "valid" {
			t.Errorf("The server has received %q (%v).", buffer[:n], err)
		}
	})
}

// TestUDPChecksum checks packets with all checksums. Zero would mean that there is none.
func TestUDPChecksum(t *testing.T) {
	for _, v := range versions {
		from, to := v.server(), netip.AddrPortFrom(v.program.Addr(), 1234)
		for i := range 1 << 16 {
			pkt := newPacket(header.UDPProtocolNumber, from, to, []byte{byte(i >> 8), byte(i)})
			udp := header.UDP(pkt.TransportHeader().Slice())
			if udp.Checksum() == 0 || !udp.IsChecksumValid(from.Addr(), to.Addr(), pkt.Data().Checksum()) {
				t.Fatalf("The checksum of the packet %d is %#x.", i, udp.Checksum())
			}
			pkt.DecRef()
		}
	}
}

// TestUDPRefused checks the messages that a program gets if its datagram does not reach the destination.
func TestUDPRefused(t *testing.T) {
	forEachVersion(t, func(t *testing.T, v version) {
		port, host := []byte{byte(header.ICMPv4DstUnreachable), byte(header.ICMPv4PortUnreachable)},
			[]byte{byte(header.ICMPv4DstUnreachable), byte(header.ICMPv4HostUnreachable)}
		protocol := header.ICMPv4ProtocolNumber
		if v.loopback.Is6() {
			port, host = []byte{byte(header.ICMPv6DstUnreachable), byte(header.ICMPv6PortUnreachable)},
				[]byte{byte(header.ICMPv6DstUnreachable), byte(header.ICMPv6AddressUnreachable)}
			protocol = header.ICMPv6ProtocolNumber
		}
		program := netip.AddrPortFrom(v.program.Addr(), 1234)
		for name, test := range map[string]struct {
			to   netip.AddrPort
			want []byte // the type and the code
		}{
			"by server":   {v.server(), port},
			"other port":  {netip.AddrPortFrom(v.stack.Addr(), dnsPort+1), port},
			"unavailable": {netip.AddrPortFrom(v.unavailable, dnsPort), host},
		} {
			t.Run(name, func(t *testing.T) {
				device := newTestDevice(t, unusedPort(t, "udp", v.loopback))
				for range 3 { // An error must not prevent further packets.
					request := newPacket(header.UDPProtocolNumber, program, test.to, []byte("request"))
					device.inject(request, program, test.to)
					answer := device.read(t)
					if got := answer.TransportHeader().Slice(); answer.TransportProtocolNumber != protocol || !bytes.Equal(got[:2], test.want) {
						t.Errorf("The answer has the protocol %d and starts with %v, want %d and %v.",
							answer.TransportProtocolNumber, got, protocol, test.want)
					}
					if from := answer.Network().SourceAddress(); from != test.to.Addr() {
						t.Errorf("The answer comes from %s instead of %s.", from, test.to.Addr())
					}
					// The kernel identifies the socket with the beginning of the packet, which the answer contains.
					quoted := answer.Data().AsRange().ToSlice()
					ports := quoted[len(request.NetworkHeader().Slice()):][:4]
					if want := request.TransportHeader().Slice()[:4]; !bytes.Equal(ports, want) {
						t.Errorf("The answer refers to a packet with the ports %v instead of %v.", ports, want)
					}
				}
			})
		}
	})
}
