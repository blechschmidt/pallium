package forward

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	testTimeout = 10 * time.Second
	hostPort    = 2000
	guestPort   = 3000
)

var lastAddress atomic.Uint32

// newAddress returns an address of the loopback interface that no other test uses at the same time.
func newAddress() netip.Addr {
	pid := os.Getpid()
	return netip.AddrFrom4([4]byte{127, byte(pid >> 8), byte(pid), byte(lastAddress.Add(1))})
}

// newForward returns a configuration that leads from one address of the loopback interface to another one.
func newForward(protocol string) config.LocalForward {
	return config.LocalForward{
		Protocol: protocol, Host: netip.AddrPortFrom(newAddress(), hostPort), Guest: netip.AddrPortFrom(newAddress(), guestPort),
	}
}

// start makes a port available until the result is called.
func start(t *testing.T, forward config.LocalForward) (end func() error) {
	t.Helper()
	var cleanup sysutil.Cleanup
	t.Cleanup(func() { cleanup.Run() })
	if err := Start([]config.LocalForward{forward}, network.Current, &cleanup); err != nil {
		t.Fatal(err)
	}
	return cleanup.Run
}

func listenTCP(t *testing.T, address netip.AddrPort) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	listener.SetDeadline(time.Now().Add(testTimeout))
	return listener
}

// connectTCP returns both ends of a new connection through a port.
func connectTCP(t *testing.T, forward config.LocalForward, listener *net.TCPListener) (client, server *net.TCPConn) {
	t.Helper()
	client = dialTCP(t, forward)
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	server.SetDeadline(time.Now().Add(testTimeout))
	return client, server
}

func dialTCP(t *testing.T, forward config.LocalForward) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", forward.Host.String(), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(testTimeout))
	return conn.(*net.TCPConn)
}

func TestTCP(t *testing.T) {
	forward := newForward("tcp")
	start(t, forward)
	client, server := connectTCP(t, forward, listenTCP(t, forward.Guest))
	if address := server.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(); !address.IsLoopback() {
		t.Errorf("The server sees the address %v.", address)
	}
	data := make([]byte, 3<<20)
	rand.NewChaCha8([32]byte{}).Read(data)
	go func() {
		client.Write(data)
		client.CloseWrite()
	}()
	// The server answers only after the client has sent everything.
	got, err := io.ReadAll(server)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("The server got %d of %d bytes (%v).", len(got), len(data), err)
	}
	go func() {
		server.Write(data[1:])
		server.Close()
	}()
	if got, err := io.ReadAll(client); err != nil || !bytes.Equal(got, data[1:]) {
		t.Errorf("The client got %d of %d bytes (%v).", len(got), len(data)-1, err)
	}
}

// expectReset makes sure that a connection ends with an error.
func expectReset(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("got the error %v, want a reset", err)
	}
}

func TestTCPRefused(t *testing.T) {
	forward := newForward("tcp")
	start(t, forward)
	for range 200 { // more than can be established at the same time
		// The reset can arrive before the client knows that the connection exists.
		if conn, err := net.Dial("tcp4", forward.Host.String()); err == nil {
			conn.SetDeadline(time.Now().Add(testTimeout))
			expectReset(t, conn)
			conn.Close()
		} else if !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("got the error %v, want a reset", err)
		}
	}
	// The port remains usable.
	connectTCP(t, forward, listenTCP(t, forward.Guest))
}

func TestTCPReset(t *testing.T) {
	forward := newForward("tcp")
	start(t, forward)
	listener := listenTCP(t, forward.Guest)
	client, server := connectTCP(t, forward, listener)
	server.SetLinger(0)
	server.Close()
	expectReset(t, client)
	client, server = connectTCP(t, forward, listener)
	client.SetLinger(0)
	client.Close()
	expectReset(t, server)
}

// countFiles returns the number of files that this process has opened.
func countFiles(t *testing.T) int {
	t.Helper()
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

func TestTCPEnd(t *testing.T) {
	forward := newForward("tcp")
	end := start(t, forward)
	client, server := connectTCP(t, forward, listenTCP(t, forward.Guest))
	client.Write([]byte("a")) // makes sure that the connection is complete
	if _, err := server.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	before := countFiles(t)
	if err := end(); err != nil {
		t.Error(err)
	}
	if closed := before - countFiles(t); closed != 3 { // the listener and both connections
		t.Errorf("The end has closed %d sockets.", closed)
	}
	expectReset(t, client)
	expectReset(t, server)
	if conn, err := net.Dial("tcp4", forward.Host.String()); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("got %v and the error %v after the end", conn, err)
	}
	start(t, forward) // The port is available again.
}

// isConfirmed says whether the other side has received everything including the end of the stream.
func isConfirmed(t *testing.T, conn *net.TCPConn) (confirmed bool) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		confirmed = err == nil && info.State == unix.BPF_TCP_FIN_WAIT2
	})
	return confirmed
}

// startAnswer lets a server send an answer and end its connection. When the function returns, the current process has a part
// of the answer, because the client has not read anything yet. The last result closes the port.
func startAnswer(t *testing.T) (client net.Conn, answer []byte, end func() error) {
	t.Helper()
	forward := newForward("tcp")
	end = start(t, forward)
	listener := listenTCP(t, forward.Guest)
	// The size of the send buffer for a client depends on the number of packets that its receive buffer can take. For this
	// one, the kernel keeps about 32 KiB, no matter how fast it reads.
	dialer := net.Dialer{Timeout: testTimeout, Control: func(_, _ string, conn syscall.RawConn) error {
		var optionErr error
		err := conn.Control(func(fd uintptr) {
			optionErr = errors.Join(
				unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1400),
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<10),
			)
		})
		return errors.Join(err, optionErr)
	}}
	client, err := dialer.Dial("tcp4", forward.Host.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(testTimeout))
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	answer = make([]byte, 80<<10) // The current process and its connection with the server have space for the rest.
	rand.NewChaCha8([32]byte{}).Read(answer)
	if _, err := server.Write(answer); err != nil {
		t.Fatal(err)
	}
	server.CloseWrite()
	// The end of a session waits for this before it closes the ports.
	for deadline := time.Now().Add(testTimeout); !isConfirmed(t, server); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("The current process does not receive the answer.")
		}
	}
	return client, answer, end
}

// TestTCPEndLastAnswer checks that a client gets everything from a server that has ended before the port.
func TestTCPEndLastAnswer(t *testing.T) {
	client, answer, end := startAnswer(t)
	ended := make(chan error, 1)
	go func() { ended <- end() }()
	var got []byte
	var err error
	for buffer := make([]byte, 16<<10); err == nil; {
		time.Sleep(10 * time.Millisecond) // The client is still busy when the current process has nothing left to do.
		var n int
		n, err = client.Read(buffer)
		got = append(got, buffer[:n]...)
	}
	if err != io.EOF || !bytes.Equal(got, answer) {
		t.Errorf("The client has got %d of %d bytes (%v).", len(got), len(answer), err)
	}
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

// TestTCPEndStalledClient does the same with a client that does not read anything. It must neither prevent the end, nor
// think that it has got everything.
func TestTCPEndStalledClient(t *testing.T) {
	client, answer, end := startAnswer(t)
	defer slog.SetDefault(slog.Default())
	var messages bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&messages, nil)))
	begin := time.Now()
	if err := end(); err != nil {
		t.Error(err)
	}
	if duration := time.Since(begin); duration > finishTimeout/2 {
		t.Errorf("The end has taken %v.", duration)
	}
	const want = "Clients of forwarded ports have not received everything that the programs have sent."
	if !strings.Contains(messages.String(), want) {
		t.Errorf("got the messages %q, want %q", messages.String(), want)
	}
	if got, err := io.ReadAll(client); !errors.Is(err, syscall.ECONNRESET) || len(got) >= len(answer) {
		t.Errorf("The client has got %d of %d bytes (%v), want a reset.", len(got), len(answer), err)
	}
}

// TestTCPEndWithoutServer checks that a server that does not answer does not delay the end.
func TestTCPEndWithoutServer(t *testing.T) {
	forward := newForward("tcp")
	end := start(t, forward)
	// If the queue of a listener is full, the kernel does not answer to further attempts.
	listener, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(listener)
	if err := errors.Join(
		unix.Bind(listener, &unix.SockaddrInet4{Addr: forward.Guest.Addr().As4(), Port: int(forward.Guest.Port())}),
		unix.Listen(listener, 0),
	); err != nil {
		t.Fatal(err)
	}
	first := dialTCP(t, forward)
	time.Sleep(100 * time.Millisecond)
	second := dialTCP(t, forward)
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if err := end(); err != nil {
		t.Error(err)
	}
	if duration := time.Since(start); duration > time.Second {
		t.Errorf("The end has taken %v.", duration)
	}
	expectReset(t, first)
	expectReset(t, second)
}

func listenUDP(t *testing.T, address netip.AddrPort) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(testTimeout))
	return conn
}

func dialUDP(t *testing.T, address netip.AddrPort) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(testTimeout))
	return conn
}

// lost is the content of datagrams that need not arrive.
const lost = "lost"

// exchange sends a datagram from the client to the server, and the answer back. It returns the address that the server
// sees.
func exchange(t *testing.T, client, server *net.UDPConn, data []byte) netip.AddrPort {
	t.Helper()
	if _, err := client.Write(data); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, maxDatagram)
	n, from, err := server.ReadFromUDPAddrPort(buffer)
	for err == nil && string(buffer[:n]) == lost {
		n, from, err = server.ReadFromUDPAddrPort(buffer)
	}
	if err != nil || !bytes.Equal(buffer[:n], data) {
		t.Fatalf("The server got %d of %d bytes (%v).", n, len(data), err)
	}
	if _, err := server.WriteToUDPAddrPort(data, from); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Read(buffer); err != nil || !bytes.Equal(buffer[:n], data) {
		t.Fatalf("The client got %d of %d bytes (%v).", n, len(data), err)
	}
	return from
}

func TestUDP(t *testing.T) {
	forward := newForward("udp")
	start(t, forward)
	server := listenUDP(t, forward.Guest)
	first, second := dialUDP(t, forward.Host), dialUDP(t, forward.Host)
	address := exchange(t, first, server, []byte("first"))
	if other := exchange(t, second, server, []byte("second")); other == address {
		t.Errorf("Both clients have the address %v.", other)
	}
	const largest = 65507 // for IPv4
	for _, size := range []int{0, 1, 1472, largest} {
		if again := exchange(t, first, server, make([]byte, size)); again != address {
			t.Errorf("The address of the client has changed from %v to %v.", address, again)
		}
	}
}

func TestUDPAnswerAddress(t *testing.T) {
	forward := newForward("udp")
	used := forward.Host.Addr()
	forward.Host = netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(20000+os.Getpid()%10000))
	start(t, forward)
	// This client accepts only answers from the address that it uses, although that is not the usual one.
	exchange(t, dialUDP(t, netip.AddrPortFrom(used, forward.Host.Port())), listenUDP(t, forward.Guest), []byte("data"))
}

func TestUDPWithoutServer(t *testing.T) {
	forward := newForward("udp")
	start(t, forward)
	client := dialUDP(t, forward.Host)
	sendLost := func() {
		for range 3 {
			if _, err := client.Write([]byte(lost)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	sendLost()
	server := listenUDP(t, forward.Guest)
	address := exchange(t, client, server, []byte("first"))
	server.Close()
	sendLost()
	if again := exchange(t, client, listenUDP(t, forward.Guest), []byte("second")); again != address {
		t.Errorf("The address of the client has changed from %v to %v.", address, again)
	}
}

func TestUDPEnd(t *testing.T) {
	forward := newForward("udp")
	end := start(t, forward)
	client := dialUDP(t, forward.Host)
	exchange(t, client, listenUDP(t, forward.Guest), []byte("data"))
	before := countFiles(t)
	if err := end(); err != nil {
		t.Error(err)
	}
	// The end does not wait until the socket in the session is closed, but that does not take long.
	for deadline := time.Now().Add(testTimeout); before-countFiles(t) != 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("The end has closed %d sockets.", before-countFiles(t))
		}
	}
	client.Write([]byte("more"))
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("got the error %v after the end", err)
	}
	start(t, forward) // The port is available again.
}

func TestPortInUse(t *testing.T) {
	for _, protocol := range []string{"tcp", "udp"} {
		var cleanup sysutil.Cleanup
		forward := newForward(protocol)
		err := Start([]config.LocalForward{forward, forward}, network.Current, &cleanup)
		if !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), forward.String()) {
			t.Errorf("%s: got the error %v", protocol, err)
		}
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
		start(t, forward) // The first one has ended.
	}
}
