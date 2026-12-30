package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// idleTimeout is the time after which an unused connection is closed. Servers do the same after some time.
	idleTimeout = 10 * time.Second
	// maxIdle limits the number of unused connections.
	maxIdle = 16
	// minimumSize is the size of the answers that every client accepts over UDP.
	minimumSize = 512
)

// askOverTCP is like ask, but it uses TCP. An answer that is too long for the client is shortened, so that the client asks
// again over TCP.
func (f *forwarder) askOverTCP(ctx context.Context, server netip.AddrPort, query []byte) ([]byte, error) {
	if conn := f.idle.take(server); conn != nil {
		// The server can close the connection at any time. This is no reason to give up.
		if answer, err := f.exchangeOver(ctx, conn, server, query); err == nil {
			return answer, nil
		}
	}
	conn, err := f.dial(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	answer, err := f.exchangeOver(ctx, conn, server, query)
	if err != nil {
		return nil, fmt.Errorf("the DNS server %s has not answered: %w", server, err)
	}
	return answer, nil
}

// exchangeOver sends a query over a connection to a server and returns the answer. After that, the connection is available
// for other queries, unless there was an error.
func (f *forwarder) exchangeOver(ctx context.Context, conn net.Conn, server netip.AddrPort, query []byte) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	answer, err := exchangeMessages(conn, query)
	if stop() && err == nil {
		f.idle.put(server, conn)
	} else {
		conn.Close() // it can have a deadline or the rest of an answer
	}
	return fit(answer, query), err
}

// exchangeMessages sends a query and waits for the answer. In a connection, the length precedes each message.
//
// The query gets another ID. Clients can use the same one several times, and a server that has answered an earlier query twice
// must not answer this one.
func exchangeMessages(conn io.ReadWriter, query []byte) ([]byte, error) {
	id := [2]byte(query)
	query = slices.Clone(query)
	rand.Read(query[:len(id)])
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	for {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return nil, err
		}
		message := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(conn, message); err != nil {
			return nil, err
		}
		if isAnswerTo(message, query) {
			copy(message, id[:])
			return message, nil
		}
	}
}

// fit returns the answer to a query that has arrived over UDP. If it is longer than the client accepts, only the hint that
// it is incomplete remains.
func fit(answer, query []byte) []byte {
	if len(answer) <= acceptedSize(query) {
		return answer
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(answer)
	if err != nil {
		return answer
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return answer
	}
	header.Truncated = true
	message := dnsmessage.Message{Header: header, Questions: questions}
	if short, err := message.Pack(); err == nil {
		return short
	}
	return answer
}

// acceptedSize returns the size of the largest answer that the client accepts over UDP. It can say so in the query (RFC
// 6891).
func acceptedSize(query []byte) int {
	var parser dnsmessage.Parser
	if _, err := parser.Start(query); err != nil {
		return minimumSize
	}
	for _, skip := range []func() error{parser.SkipAllQuestions, parser.SkipAllAnswers, parser.SkipAllAuthorities} {
		if err := skip(); err != nil {
			return minimumSize
		}
	}
	for {
		header, err := parser.AdditionalHeader()
		if err != nil {
			return minimumSize
		}
		if header.Type == dnsmessage.TypeOPT {
			return max(minimumSize, int(header.Class))
		}
		if err := parser.SkipAdditional(); err != nil {
			return minimumSize
		}
	}
}

// idleConnections contains connections to servers that wait for the next query. Without them, each query would need a new
// connection, which takes several times as long as the query itself.
type idleConnections struct {
	mu          sync.Mutex
	connections []idleConnection
	closed      bool
}

type idleConnection struct {
	net.Conn
	server netip.AddrPort
	since  time.Time
}

// take returns the connection to a server that has been used last, or nil if there is none.
func (c *idleConnections) take(server netip.AddrPort) net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.connections) - 1; i >= 0; i-- {
		if found := c.connections[i]; found.server == server && time.Since(found.since) < idleTimeout {
			c.connections = append(c.connections[:i], c.connections[i+1:]...)
			return found.Conn
		}
	}
	return nil
}

// put makes a connection available for a short time.
func (c *idleConnections) put(server netip.AddrPort, conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || len(c.connections) >= maxIdle {
		conn.Close()
		return
	}
	c.connections = append(c.connections, idleConnection{conn, server, time.Now()})
	time.AfterFunc(idleTimeout, c.expire)
}

// expire closes the connections that nobody has used for some time.
func (c *idleConnections) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	var remaining []idleConnection
	for _, conn := range c.connections {
		if time.Since(conn.since) < idleTimeout {
			remaining = append(remaining, conn)
		} else {
			conn.Close()
		}
	}
	c.connections = remaining
}

// close closes all connections, and those that are still in use as soon as they are idle.
func (c *idleConnections) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, conn := range c.connections {
		conn.Close()
	}
	c.connections, c.closed = nil, true
	return nil
}
