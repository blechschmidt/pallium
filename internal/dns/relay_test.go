package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const testTimeout = 20 * time.Second

var (
	loopback  = network.End{Space: network.Current, Name: "lo"}
	localhost = netip.MustParseAddr("127.0.0.1")
)

// server is a DNS server that counts the queries.
type server struct {
	address netip.AddrPort
	asked   atomic.Int32
}

// startServer starts a server that answers with the result of a function, or not at all if it is nil.
func startServer(t *testing.T, address string, answer func(query []byte) []byte) *server {
	t.Helper()
	return startServerAt(t, netip.AddrPortFrom(netip.MustParseAddr(address), 0), answer)
}

func startServerAt(t *testing.T, address netip.AddrPort, answer func(query []byte) []byte) *server {
	t.Helper()
	conn, listener := listen(t, address)
	t.Cleanup(func() {
		conn.Close()
		listener.Close()
	})
	s := &server{address: listener.Addr().(*net.TCPAddr).AddrPort()}
	go func() {
		buffer := make([]byte, 64<<10)
		for {
			size, client, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			s.asked.Add(1)
			if data := answer(slices.Clone(buffer[:size])); data != nil {
				conn.WriteTo(data, client)
			}
		}
	}()
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			s.asked.Add(1)
			go func() {
				defer client.Close()
				for {
					query, err := readMessage(client)
					if err != nil {
						return
					}
					if data := answer(query); data != nil {
						writeMessage(client, data)
					}
				}
			}()
		}
	}()
	return s
}

// listen returns sockets for both protocols with the same port. If the port of the address is 0, it is an unused one.
func listen(t *testing.T, address netip.AddrPort) (net.PacketConn, net.Listener) {
	t.Helper()
	for {
		conn, err := net.ListenPacket("udp", address.String())
		if err != nil {
			t.Skipf("cannot use the address %s: %v", address, err)
		}
		listener, err := net.Listen("tcp", conn.LocalAddr().String())
		if err == nil {
			return conn, listener
		}
		conn.Close()
		// A connection of any program can use the port for TCP.
		if address.Port() != 0 || !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
}

// readMessage reads a message from a TCP connection, where its length precedes it.
func readMessage(conn net.Conn) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err := io.ReadFull(conn, message)
	return message, err
}

func writeMessage(conn io.Writer, message []byte) {
	conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...))
}

// unusedPort returns a port of the address at which nobody listens.
func unusedPort(t *testing.T, address netip.Addr) netip.AddrPort {
	t.Helper()
	conn, listener := listen(t, netip.AddrPortFrom(address, 0))
	defer conn.Close()
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

// relayTo starts a relay and returns its address.
func relayTo(t *testing.T, servers ...netip.AddrPort) (address netip.AddrPort, end func() error) {
	t.Helper()
	return startForwarder(t, &forwarder{space: network.Current, servers: servers})
}

func startForwarder(t *testing.T, f *forwarder) (address netip.AddrPort, end func() error) {
	t.Helper()
	cleanup := &sysutil.Cleanup{}
	t.Cleanup(func() { cleanup.Run() })
	if f.idle != nil {
		cleanup.Add(f.idle.close)
	}
	for {
		address = unusedPort(t, f.servers[0].Addr())
		err := startRelay(loopback, []netip.AddrPort{address}, f, cleanup)
		if err == nil {
			return address, cleanup.Run
		}
		if !errors.Is(err, syscall.EADDRINUSE) { // Otherwise, another program has taken the port in the meantime.
			t.Fatal(err)
		}
	}
}

func newQuery(t *testing.T, id uint16) []byte {
	t.Helper()
	query := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET,
		}},
	}
	data, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// answerOf returns the answer of the servers in the tests to a query. The relay must not depend on its content.
func answerOf(query []byte) []byte {
	answer := append(slices.Clone(query), bytes.Repeat([]byte("data"), 1000)...)
	answer[2] |= 0x80
	return answer
}

func dial(t *testing.T, protocol string, address netip.AddrPort) net.Conn {
	t.Helper()
	conn, err := net.Dial(protocol, address.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(testTimeout))
	return conn
}

func receive(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	buffer := make([]byte, 64<<10)
	size, err := conn.Read(buffer)
	if err != nil {
		t.Fatal(err)
	}
	return buffer[:size]
}

func TestRelay(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1"} {
		t.Run(address, func(t *testing.T) {
			relay, _ := relayTo(t, startServer(t, address, answerOf).address)
			udp, tcp := dial(t, "udp", relay), dial(t, "tcp", relay)
			for id := range uint16(3) {
				query := newQuery(t, id)
				udp.Write(query)
				if got := receive(t, udp); !bytes.Equal(got, answerOf(query)) {
					t.Errorf("got another answer than that of the server: %q", got)
				}
				writeMessage(tcp, query)
				if got, err := readMessage(tcp); err != nil || !bytes.Equal(got, answerOf(query)) {
					t.Errorf("got another answer than that of the server over TCP: %q, %v", got, err)
				}
			}
		})
	}
}

// TestRelayOrder checks which servers the relay asks if some of them do not work.
func TestRelayOrder(t *testing.T) {
	for _, protocol := range []string{"udp", "tcp"} {
		t.Run(protocol, func(t *testing.T) {
			first := unusedPort(t, localhost)
			working, other := startServer(t, "127.0.0.1", answerOf), startServer(t, "127.0.0.1", answerOf)
			relay, _ := relayTo(t, first, working.address, other.address)
			ask := func() {
				start, conn, query := time.Now(), dial(t, protocol, relay), newQuery(t, 1)
				if protocol == "udp" {
					conn.Write(query)
					receive(t, conn)
				} else {
					writeMessage(conn, query)
					if _, err := readMessage(conn); err != nil {
						t.Error(err)
					}
				}
				if duration := time.Since(start); duration >= patience {
					t.Errorf("The answer has taken %v.", duration)
				}
			}
			ask()
			// The relay continues to use the server that has answered, even if the first one works by now.
			late := startServerAt(t, first, answerOf)
			ask()
			if a, b, c := late.asked.Load(), working.asked.Load(), other.asked.Load(); a != 0 || b != 2 || c != 0 {
				t.Errorf("The servers got %d, %d and %d queries.", a, b, c)
			}
		})
	}
}

// TestRelaySilentServer checks that the relay asks the next server if one does not answer. After that, it prefers the
// one that works.
func TestRelaySilentServer(t *testing.T) {
	t.Parallel()
	silent := startServer(t, "127.0.0.1", func([]byte) []byte { return nil })
	working := startServer(t, "127.0.0.1", answerOf)
	relay, _ := relayTo(t, silent.address, working.address)
	conn := dial(t, "udp", relay)
	for id := range uint16(3) {
		start := time.Now()
		conn.Write(newQuery(t, id))
		receive(t, conn)
		if duration := time.Since(start); (duration > patience) != (id == 0) {
			t.Errorf("The answer %d has taken %v.", id, duration)
		}
	}
	if asked := silent.asked.Load(); asked != 1 {
		t.Errorf("The silent server got %d queries.", asked)
	}
}

// TestRelayRefusal checks that the relay asks the next server if one cannot help.
func TestRelayRefusal(t *testing.T) {
	const success, failure, unknownName = dnsmessage.RCodeSuccess, dnsmessage.RCodeServerFailure, dnsmessage.RCodeNameError
	const notImplemented, refused = dnsmessage.RCodeNotImplemented, dnsmessage.RCodeRefused
	for _, test := range []struct {
		first, second, want dnsmessage.RCode
		// asked contains the numbers of queries that the servers get if the client asks twice.
		asked [2]int32
	}{
		{failure, success, success, [2]int32{1, 2}},
		{notImplemented, success, success, [2]int32{1, 2}},
		{refused, success, success, [2]int32{1, 2}},
		{unknownName, success, unknownName, [2]int32{2, 0}},
		{refused, failure, refused, [2]int32{2, 2}},
		{refused, unknownName, unknownName, [2]int32{1, 2}},
	} {
		t.Run(fmt.Sprintf("%v and %v", test.first, test.second), func(t *testing.T) {
			var servers [2]*server
			for i, code := range []dnsmessage.RCode{test.first, test.second} {
				servers[i] = startServer(t, "127.0.0.1", func(query []byte) []byte {
					answer := answerOf(query)
					answer[3] = 0x80 | byte(code)
					return answer
				})
			}
			relay, _ := relayTo(t, servers[0].address, servers[1].address)
			conn, start := dial(t, "udp", relay), time.Now()
			for id := range uint16(2) {
				conn.Write(newQuery(t, id))
				if got := dnsmessage.RCode(receive(t, conn)[3] & 0xf); got != test.want {
					t.Errorf("got %v, want %v", got, test.want)
				}
			}
			if duration := time.Since(start); duration >= patience {
				t.Errorf("The answers have taken %v.", duration)
			}
			if asked := [2]int32{servers[0].asked.Load(), servers[1].asked.Load()}; asked != test.asked {
				t.Errorf("The servers got %d queries, want %d.", asked, test.asked)
			}
		})
	}
	// If a query to the server that has helped is lost, the relay does not change to one that refuses all of them.
	t.Run("lost query", func(t *testing.T) {
		t.Parallel()
		var queries atomic.Int32
		good := startServer(t, "127.0.0.1", func(query []byte) []byte {
			if queries.Add(1) == 1 {
				return nil
			}
			return answerOf(query)
		})
		bad := startServer(t, "127.0.0.1", func(query []byte) []byte {
			answer := answerOf(query)
			answer[3] = byte(refused)
			return answer
		})
		relay, _ := relayTo(t, good.address, bad.address)
		dial(t, "udp", relay).Write(newQuery(t, 1))
		for deadline := time.Now().Add(testTimeout); bad.asked.Load() == 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("The relay does not ask the second server.")
			}
		}
		conn, query := dial(t, "udp", relay), newQuery(t, 2)
		conn.Write(query)
		if got := receive(t, conn); !bytes.Equal(got, answerOf(query)) {
			t.Errorf("got the answer %q", got)
		}
	})
}

// TestRelaySlowServer checks that the answer of a slow server is not lost.
func TestRelaySlowServer(t *testing.T) {
	t.Parallel()
	slow := startServer(t, "127.0.0.1", func(query []byte) []byte {
		time.Sleep(patience + time.Second)
		return answerOf(query)
	})
	relay, _ := relayTo(t, slow.address, unusedPort(t, localhost))
	conn, query := dial(t, "udp", relay), newQuery(t, 1)
	conn.Write(query)
	if got := receive(t, conn); !bytes.Equal(got, answerOf(query)) {
		t.Errorf("got the answer %q", got)
	}
}

func TestRelayFailure(t *testing.T) {
	relay, _ := relayTo(t, unusedPort(t, localhost), unusedPort(t, localhost))
	conn := dial(t, "udp", relay)
	conn.Write(newQuery(t, 0x1234))
	var answer dnsmessage.Message
	if err := answer.Unpack(receive(t, conn)); err != nil {
		t.Fatal(err)
	}
	if h := answer.Header; h.ID != 0x1234 || !h.Response || !h.RecursionDesired || h.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("got the header %v", h.GoString())
	}
	if len(answer.Questions) != 1 || answer.Questions[0].Name.String() != "example.com." {
		t.Errorf("got the questions %v", answer.Questions)
	}
	// Without a server, a connection must not look as if it had ended normally. The reset can arrive before the client
	// knows that the connection exists.
	tcp, err := net.Dial("tcp", relay.String())
	if err == nil {
		defer tcp.Close()
		tcp.SetDeadline(time.Now().Add(testTimeout))
		_, err = tcp.Read(make([]byte, 1))
	}
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("got the error %v over TCP, want a reset", err)
	}
}

// TestRelayInvalidMessages checks that nobody can confuse the relay with messages that are not queries or answers.
func TestRelayInvalidMessages(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	relay, _ := relayTo(t, conn.LocalAddr().(*net.UDPAddr).AddrPort())
	client, query := dial(t, "udp", relay), newQuery(t, 0x1234)
	client.Write(nil)
	client.Write(query[:headerLength-1])
	client.Write(answerOf(query))
	client.Write(query)
	buffer := make([]byte, 64<<10)
	var forwarder net.Addr
	for conn.SetReadDeadline(time.Now().Add(testTimeout)); ; conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) {
		size, from, err := conn.ReadFrom(buffer)
		if err != nil && forwarder != nil {
			break // There is nothing apart from the query.
		}
		if err != nil || !bytes.Equal(buffer[:size], query) {
			t.Fatalf("The server got %q (%v).", buffer[:size], err)
		}
		forwarder = from
	}
	for _, message := range [][]byte{
		nil, query[:3], answerOf(query)[:headerLength-1], query, answerOf(newQuery(t, 0x1235)), answerOf(newQuery(t, 0x1134)), answerOf(query),
	} {
		conn.WriteTo(message, forwarder)
	}
	if got := receive(t, client); !bytes.Equal(got, answerOf(query)) {
		t.Errorf("got the answer %q", got)
	}
}

// TestRelayParallelQueries checks that a query does not have to wait for the answer to another one.
func TestRelayParallelQueries(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(queryTimeout / 2))
	relay, _ := relayTo(t, conn.LocalAddr().(*net.UDPAddr).AddrPort())
	client := dial(t, "udp", relay)
	client.Write(newQuery(t, 1))
	client.Write(newQuery(t, 2))
	for range 2 {
		if _, _, err := conn.ReadFrom(make([]byte, 64<<10)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRelayManyQueries checks that all queries get an answer, even if there are more than the relay handles at once.
func TestRelayManyQueries(t *testing.T) {
	const count = 3 * maxActive
	relay, _ := relayTo(t, startServer(t, "127.0.0.1", answerOf).address)
	conn := dial(t, "udp", relay)
	received := make(map[uint16]bool)
	for id := range uint16(count) {
		conn.Write(newQuery(t, id))
		if id%16 == 15 { // The buffers of the sockets are not large enough for all of them.
			for range 16 {
				received[binary.BigEndian.Uint16(receive(t, conn))] = true
			}
		}
	}
	if len(received) != count {
		t.Errorf("There are answers to %d of %d queries.", len(received), count)
	}
}

// TestRelayEnd checks that nothing delays the end of the relay, and that nothing remains.
func TestRelayEnd(t *testing.T) {
	silent := startServer(t, "127.0.0.1", func([]byte) []byte { return nil })
	relay, end := relayTo(t, silent.address)
	udp, tcp := dial(t, "udp", relay), dial(t, "tcp", relay)
	udp.Write(newQuery(t, 1))
	writeMessage(tcp, newQuery(t, 2))
	for deadline := time.Now().Add(testTimeout); silent.asked.Load() < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("The server has not got the queries.")
		}
	}
	start := time.Now()
	if err := end(); err != nil {
		t.Error(err)
	}
	if duration := time.Since(start); duration > time.Second {
		t.Errorf("The end has taken %v.", duration)
	}
	if _, err := tcp.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("got the error %v over TCP, want a reset", err)
	}
	again := &sysutil.Cleanup{}
	defer again.Run()
	if err := startRelay(loopback, []netip.AddrPort{relay}, &forwarder{}, again); err != nil {
		t.Errorf("The address is still in use: %v", err)
	}
}

func TestStartRelayError(t *testing.T) {
	address := startServer(t, "127.0.0.1", answerOf).address
	cleanup := &sysutil.Cleanup{}
	defer cleanup.Run()
	if err := startRelay(loopback, []netip.AddrPort{address}, nil, cleanup); err == nil {
		t.Error("The relay has started although its address is in use.")
	}
}
