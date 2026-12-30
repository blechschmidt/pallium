package netstack

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/blechschmidt/pallium/internal/relay"
)

const (
	// connectTimeout limits how long the host tries to connect to a server. As long as a program gets no answer, it asks
	// again, which starts the next attempt.
	connectTimeout = time.Minute
	// maxAttempts limits the number of connections that are being established at the same time.
	maxAttempts = 4096
)

// connections accepts the TCP connections of the programs.
type connections struct {
	*netStack
	dialer net.Dialer

	mu sync.Mutex
	// attempts contains the connections that are being established.
	attempts map[stack.TransportEndpointID]attempt
}

// attempt is a connection that is being established.
type attempt struct {
	sequence  uint32 // that of the request
	answering bool   // whether the program can already have an answer
}

func newConnections(s *netStack) *connections {
	return &connections{
		netStack: s, attempts: make(map[stack.TransportEndpointID]attempt),
		dialer: s.config.dialer(),
	}
}

// handle processes a packet that does not belong to an existing connection. If the result is false, the stack answers
// that there is no such connection.
func (c *connections) handle(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	segment := header.TCP(pkt.TransportHeader().Slice())
	if !isRequest(segment) {
		return false
	}
	server, reason := c.config.destination(id.Local)
	if reason != accepted {
		c.reject(pkt, reason)
		return true
	}
	if request := (connectionRequest{id, segment.SequenceNumber()}); c.begin(request) {
		go c.connect(request, pkt.Clone(), server)
	}
	return true
}

// begin says whether an attempt can start. The program repeats its packet if it does not get an answer in time.
func (c *connections) begin(request connectionRequest) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.attempts[request.id]; ok || len(c.attempts) >= maxAttempts {
		return false
	}
	c.attempts[request.id] = attempt{sequence: request.sequence}
	return true
}

// beginAnswer notes that the program can request the next connection from now on, before the attempt is over.
func (c *connections) beginAnswer(request connectionRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.attempts[request.id] = attempt{sequence: request.sequence, answering: true}
}

func (c *connections) end(id stack.TransportEndpointID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.attempts, id)
}

// isOccupied says whether the stack still deals with another connection that has the addresses of the requested one.
func (c *connections) isOccupied(request connectionRequest) bool {
	c.mu.Lock()
	current, ok := c.attempts[request.id]
	c.mu.Unlock()
	if ok { // There is no reason to wait if the program only repeats the request.
		return current.answering && current.sequence != request.sequence
	}
	protocol := protocolOf(request.id.Local.Addr())
	return c.stack.FindTransportEndpoint(protocol, tcp.ProtocolNumber, request.id, nic) != nil
}

// connect connects to the server and answers the first packet of the program with the result.
func (c *connections) connect(request connectionRequest, first *stack.PacketBuffer, server netip.AddrPort) {
	defer first.DecRef()
	outside, err := c.dial(server)
	c.beginAnswer(request)
	if err != nil {
		slog.Debug("cannot connect to a server", "address", server, "error", err)
		c.reject(first, rejectionOf(err))
		c.end(request.id)
		return
	}
	forwarder := tcp.NewForwarder(c.stack, 0, 1, func(request *tcp.ForwarderRequest) { c.accept(request, server, outside) })
	if !forwarder.HandlePacket(request.id, first) { // The packet is invalid.
		outside.Reset()
		c.end(request.id)
	}
}

// dial connects the host with a server.
func (c *connections) dial(server netip.AddrPort) (*relay.TCP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	connect := func() (*net.TCPConn, error) { return c.dialer.DialTCP(ctx, "tcp", netip.AddrPort{}, server) }
	if c.config.Proxy != nil {
		connect = func() (*net.TCPConn, error) { return c.config.Proxy.Connect(ctx, &c.dialer, server) }
	}
	conn, err := connect()
	if err != nil {
		c.problems.note(err)
		return nil, err
	}
	c.problems.solve(false)
	return relay.NewTCP(conn)
}

// accept establishes the connection to the program and passes the data on in both directions.
func (c *connections) accept(request *tcp.ForwarderRequest, server netip.AddrPort, outside *relay.TCP) {
	upload := c.uploads.Begin()
	defer upload.End()
	id := request.ID()
	stream, err := newInside(request)
	c.end(id)
	if err != nil { // The program does not wait any more.
		slog.Debug("cannot accept a connection", "error", err)
		outside.Reset()
		return
	}
	slog.Debug("a program has connected to a server", "address", server)
	upload.Run(stream, outside)
}
