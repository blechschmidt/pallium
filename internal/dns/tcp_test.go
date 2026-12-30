package dns

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/blechschmidt/pallium/internal/network"
)

// tcpServer is a DNS server that only supports TCP.
type tcpServer struct {
	listener net.Listener
	address  netip.AddrPort
	// connections and queries are the numbers of those so far.
	connections, queries atomic.Int32
	// limit is the number of queries after which the server closes a connection. If it is zero, the client closes it.
	limit atomic.Int32
}

// startTCPServer starts a server that answers with the result of a function, or not at all if it is nil.
func startTCPServer(t *testing.T, address string, answer func(query []byte) []byte) *tcpServer {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Skipf("cannot use the address %s: %v", address, err)
	}
	t.Cleanup(func() { listener.Close() })
	s := &tcpServer{listener: listener, address: listener.Addr().(*net.TCPAddr).AddrPort()}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			s.connections.Add(1)
			go func() {
				defer conn.Close()
				for count := int32(1); ; count++ {
					query, err := readMessage(conn)
					if err != nil {
						return
					}
					s.queries.Add(1)
					if data := answer(query); data != nil {
						writeMessage(conn, data)
					}
					if count == s.limit.Load() {
						return
					}
				}
			}()
		}
	}()
	return s
}

// tcpRelayTo starts a relay that asks the servers over TCP.
func tcpRelayTo(t *testing.T, servers ...netip.AddrPort) (address netip.AddrPort, end func() error) {
	t.Helper()
	return startForwarder(t, &forwarder{space: network.Current, servers: servers, idle: &idleConnections{}})
}

// longAnswer returns a valid answer with the given number of addresses.
func longAnswer(t *testing.T, query []byte, count int) []byte {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		t.Error(err)
		return nil
	}
	message.Response, message.Additionals = true, nil
	for i := range count {
		message.Answers = append(message.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{15: byte(i)}},
		})
	}
	data, err := message.Pack()
	if err != nil {
		t.Error(err)
	}
	return data
}

// withSize adds the size of the answers that the client accepts to a query.
func withSize(t *testing.T, query []byte, size int) []byte {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		t.Fatal(err)
	}
	var header dnsmessage.ResourceHeader
	if err := header.SetEDNS0(size, dnsmessage.RCodeSuccess, false); err != nil {
		t.Fatal(err)
	}
	message.Additionals = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.OPTResource{}}}
	data, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestTCPProxy checks the relay for servers that are asked over TCP.
func TestTCPProxy(t *testing.T) {
	small := func(query []byte) []byte { return longAnswer(t, query, 1) }
	expect := func(t *testing.T, conn net.Conn, id uint16) {
		t.Helper()
		query := newQuery(t, id)
		conn.Write(query)
		if got := receive(t, conn); !bytes.Equal(got, small(query)) {
			t.Errorf("got the answer %q to the query %d", got, id)
		}
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			server := startTCPServer(t, address, small)
			relay, _ := tcpRelayTo(t, server.address)
			udp := dial(t, "udp", relay)
			for id := range uint16(10) {
				expect(t, udp, id)
			}
			if connections := server.connections.Load(); connections != 1 {
				t.Errorf("the relay has used %d connections for successive queries", connections)
			}
			tcp := dial(t, "tcp", relay)
			for id := range uint16(3) {
				query := newQuery(t, id)
				writeMessage(tcp, query)
				if got, err := readMessage(tcp); err != nil || !bytes.Equal(got, small(query)) {
					t.Errorf("got the answer %q over TCP (%v)", got, err)
				}
			}
		})
	}
	t.Run("long_answers", func(t *testing.T) {
		const count = 100 // more than 512 bytes, but less than 4096
		server := startTCPServer(t, "127.0.0.1:0", func(query []byte) []byte { return longAnswer(t, query, count) })
		relay, _ := tcpRelayTo(t, server.address)
		udp, tcp := dial(t, "udp", relay), dial(t, "tcp", relay)
		for _, test := range []struct {
			query    []byte
			complete bool
		}{
			{newQuery(t, 1), false}, {withSize(t, newQuery(t, 2), 1232), false}, {withSize(t, newQuery(t, 3), 100), false},
			{withSize(t, newQuery(t, 4), 4096), true},
		} {
			udp.Write(test.query)
			data := receive(t, udp)
			var answer dnsmessage.Message
			if err := answer.Unpack(data); err != nil {
				t.Fatal(err)
			}
			if test.complete && (answer.Truncated || len(answer.Answers) != count) ||
				!test.complete && (!answer.Truncated || len(answer.Answers) != 0 || len(data) > minimumSize) {
				t.Errorf("query %d: got an answer with %d bytes and %d records", answer.ID, len(data), len(answer.Answers))
			}
			if !answer.Response || len(answer.Questions) != 1 || answer.Questions[0].Name.String() != "example.com." {
				t.Errorf("got the header %v and the questions %v", answer.Header.GoString(), answer.Questions)
			}
		}
		query := newQuery(t, 5)
		writeMessage(tcp, query)
		if got, err := readMessage(tcp); err != nil || !bytes.Equal(got, longAnswer(t, query, count)) {
			t.Errorf("got another answer than that of the server over TCP (%v)", err)
		}
	})
	t.Run("closed_connection", func(t *testing.T) {
		server := startTCPServer(t, "127.0.0.1:0", small)
		server.limit.Store(2)
		relay, _ := tcpRelayTo(t, server.address)
		conn := dial(t, "udp", relay)
		for id := range uint16(9) {
			expect(t, conn, id)
		}
	})
	t.Run("refused", func(t *testing.T) {
		// A server that does not work must not end the relay.
		server := unusedPort(t, localhost)
		relay, _ := tcpRelayTo(t, server)
		conn := dial(t, "udp", relay)
		for id := range uint16(3) {
			conn.Write(newQuery(t, id))
			var answer dnsmessage.Message
			if err := answer.Unpack(receive(t, conn)); err != nil {
				t.Fatal(err)
			}
			if answer.ID != id || answer.RCode != dnsmessage.RCodeServerFailure {
				t.Errorf("got the header %v", answer.Header.GoString())
			}
		}
		startTCPServer(t, server.String(), small)
		expect(t, conn, 4)
	})
	t.Run("second_server", func(t *testing.T) {
		silent := startTCPServer(t, "127.0.0.1:0", func([]byte) []byte { return nil })
		server := startTCPServer(t, "127.0.0.1:0", small)
		for _, first := range []netip.AddrPort{unusedPort(t, localhost), silent.address} {
			relay, _ := tcpRelayTo(t, first, server.address)
			conn := dial(t, "udp", relay)
			expect(t, conn, 1)
			start := time.Now()
			expect(t, conn, 2)
			if duration := time.Since(start); duration > patience/2 {
				t.Errorf("the relay has asked the other server again (%v)", duration)
			}
		}
	})
	t.Run("parallel", func(t *testing.T) {
		const count = 50
		server := startTCPServer(t, "127.0.0.1:0", func(query []byte) []byte {
			time.Sleep(50 * time.Millisecond)
			return small(query)
		})
		relay, end := tcpRelayTo(t, server.address)
		conn := dial(t, "udp", relay)
		for id := range uint16(count) {
			conn.Write(newQuery(t, id))
		}
		received := make(map[byte]bool)
		for range count {
			received[receive(t, conn)[1]] = true
		}
		if len(received) != count {
			t.Errorf("got %d different answers instead of %d", len(received), count)
		}
		if err := end(); err != nil {
			t.Error(err)
		}
	})
}

// TestIdleConnections checks when the relay closes unused connections.
func TestIdleConnections(t *testing.T) {
	first, second := netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53")
	newConn := func() (conn net.Conn, isClosed func() bool) {
		conn, other := net.Pipe()
		return conn, func() bool {
			other.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
			_, err := other.Read(make([]byte, 1))
			return errors.Is(err, io.EOF)
		}
	}
	idle := &idleConnections{}
	a, aClosed := newConn()
	b, bClosed := newConn()
	c, cClosed := newConn()
	idle.put(first, a)
	idle.put(first, b)
	idle.put(second, c)
	if got := idle.take(first); got != b {
		t.Errorf("got %v instead of the last connection to the server", got)
	}
	if got := idle.take(second); got != c {
		t.Errorf("got %v instead of the connection to the other server", got)
	}
	if got := idle.take(second); got != nil {
		t.Errorf("got %v although there is no connection", got)
	}
	idle.put(second, c)
	idle.connections[0].since = time.Now().Add(-idleTimeout)
	if got := idle.take(first); got != nil {
		t.Errorf("got the old connection %v", got)
	}
	idle.expire()
	if !aClosed() || bClosed() || cClosed() {
		t.Error("The relay has not closed exactly the old connection.")
	}
	if err := idle.close(); err != nil {
		t.Error(err)
	}
	idle.put(first, b) // It was still in use.
	if !bClosed() || !cClosed() || len(idle.connections) != 0 {
		t.Error("There is still a connection after the end.")
	}
	for i := range maxIdle + 1 {
		conn, isClosed := newConn()
		if i == 0 {
			idle = &idleConnections{}
		}
		if idle.put(first, conn); isClosed() != (i == maxIdle) {
			t.Errorf("Connection %d is closed or not.", i)
		}
	}
}

// TestIdleTimeout checks that the relay closes a connection by itself if there are no further queries.
func TestIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		idle := &idleConnections{}
		conn, server := net.Pipe()
		defer conn.Close()
		start := time.Now()
		idle.put(netip.AddrPort{}, conn)
		server.SetReadDeadline(start.Add(time.Hour))
		if _, err := server.Read(make([]byte, 1)); err != io.EOF || time.Since(start) != idleTimeout {
			t.Errorf("The connection has ended after %v with the error %v.", time.Since(start), err)
		}
	})
}

// scriptedConn is a connection to a server that sends the results of a function as soon as it gets a query.
type scriptedConn struct {
	net.Conn
	answers  func(query []byte) [][]byte
	sent     []byte // the last data for the server
	received bytes.Buffer
}

func (c *scriptedConn) Write(data []byte) (int, error) {
	c.sent = slices.Clone(data)
	for _, message := range c.answers(c.sent[2:]) {
		writeMessage(&c.received, message)
	}
	return len(data), nil
}

func (c *scriptedConn) Read(data []byte) (int, error) { return c.received.Read(data) }

// TestExchangeMessages checks the messages in a connection. A server can also send something else than the answer, or the same
// answer twice.
func TestExchangeMessages(t *testing.T) {
	first := newQuery(t, 1)
	second := bytes.Replace(first, []byte("example"), []byte("another"), 1) // Another client has chosen the same ID.
	conn := &scriptedConn{answers: func(query []byte) [][]byte {
		other := slices.Clone(query)
		other[1]++
		answer := longAnswer(t, query, 3)
		return [][]byte{longAnswer(t, other, 1), query, nil, answer, answer}
	}}
	for _, query := range [][]byte{first, second} {
		original := slices.Clone(query)
		got, err := exchangeMessages(conn, query)
		if want := longAnswer(t, query, 3); err != nil || !bytes.Equal(got, want) {
			t.Errorf("got the answer %q (%v), want %q", got, err, want)
		}
		if length := conn.sent[:2]; !bytes.Equal(length, []byte{0, byte(len(query))}) || !bytes.Equal(conn.sent[4:], query[2:]) {
			t.Errorf("the server gets %q instead of %q", conn.sent, query)
		}
		if !bytes.Equal(query, original) {
			t.Errorf("the query has changed to %q", query)
		}
	}
	conn.answers = func([]byte) [][]byte { return nil }
	if got, err := exchangeMessages(conn, first); err != io.EOF {
		t.Errorf("got the answer %q (%v) from a server that has closed the connection", got, err)
	}
}

// TestQueryTimeout checks that a query over TCP ends together with its context.
func TestQueryTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, server := net.Pipe()
		defer server.Close()
		go io.Copy(io.Discard, server)
		time.AfterFunc(time.Hour, func() { server.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
		defer cancel()
		start, f := time.Now(), &forwarder{idle: &idleConnections{}}
		_, err := f.exchangeOver(ctx, conn, netip.AddrPort{}, newQuery(t, 1))
		if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != 7*time.Second {
			t.Errorf("got the error %v after %v", err, time.Since(start))
		}
		if _, err := conn.Write([]byte("x")); err != io.ErrClosedPipe {
			t.Errorf("the connection is still open (%v)", err)
		}
	})
}

// TestTCPProxyEnd checks that nothing delays the end of the relay.
func TestTCPProxyEnd(t *testing.T) {
	silent := startTCPServer(t, "127.0.0.1:0", func([]byte) []byte { return nil })
	relay, end := tcpRelayTo(t, silent.address)
	dial(t, "udp", relay).Write(newQuery(t, 1))
	for deadline := time.Now().Add(testTimeout); silent.queries.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("The server has not got the query.")
		}
	}
	start := time.Now()
	if err := end(); err != nil {
		t.Error(err)
	}
	if duration := time.Since(start); duration > time.Second {
		t.Errorf("The end has taken %v.", duration)
	}
	if conn, err := net.Dial("tcp", relay.String()); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("got (%v, %v), although the relay has ended", conn, err)
	}
}

// lateConn is a connection to a server that answers at the moment when the time for the query is over.
type lateConn struct {
	scriptedConn
	closed bool
}

func (c *lateConn) SetDeadline(time.Time) error { return nil }

func (c *lateConn) Close() error {
	c.closed = true
	return nil
}

// TestLateAnswer checks that the client can use an answer that has arrived just in time.
func TestLateAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	query, conn, f := newQuery(t, 1), new(lateConn), &forwarder{idle: &idleConnections{}}
	conn.answers = func(query []byte) [][]byte {
		cancel()
		return [][]byte{longAnswer(t, query, 100)}
	}
	answer, err := f.exchangeOver(ctx, conn, netip.AddrPort{}, query)
	if err != nil || !isAnswerTo(answer, query) || len(answer) > minimumSize {
		t.Errorf("got an answer with a length of %d (%v)", len(answer), err)
	}
	if !conn.closed || len(f.idle.connections) != 0 {
		t.Error("other queries can use the connection, although it has no time left")
	}
}

func TestAcceptedSize(t *testing.T) {
	query := newQuery(t, 1)
	for size, want := range map[int]int{0: 512, 511: 512, 512: 512, 1232: 1232, 65535: 65535} {
		if got := acceptedSize(withSize(t, query, size)); got != want {
			t.Errorf("got %d for a client that accepts %d bytes, want %d", got, size, want)
		}
	}
	for _, query := range [][]byte{nil, query, query[:len(query)-1], slices.Concat(query, []byte("data"))} {
		if got := acceptedSize(query); got != 512 {
			t.Errorf("got %d for the query %q", got, query)
		}
	}
}
