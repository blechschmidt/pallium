package netstack

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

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
	attempts map[stack.TransportEndpointID]struct{}
}

func newConnections(s *netStack) *connections {
	return &connections{
		netStack: s, attempts: make(map[stack.TransportEndpointID]struct{}),
		dialer: net.Dialer{Timeout: connectTimeout, Control: s.config.control, KeepAliveConfig: relay.KeepAlive},
	}
}

// handle processes a packet that does not belong to an existing connection. If the result is false, the stack answers
// that there is no such connection.
func (c *connections) handle(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	const relevant = header.TCPFlagSyn | header.TCPFlagAck | header.TCPFlagRst | header.TCPFlagFin
	if header.TCP(pkt.TransportHeader().Slice()).Flags()&relevant != header.TCPFlagSyn {
		return false
	}
	server, reason := c.config.destination(id.Local)
	if reason != accepted {
		c.reject(pkt, reason)
		return true
	}
	if c.begin(id) {
		go c.connect(id, pkt.Clone(), server)
	}
	return true
}

// begin says whether an attempt can start. The program repeats its packet if it does not get an answer in time.
func (c *connections) begin(id stack.TransportEndpointID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.attempts[id]; ok || len(c.attempts) >= maxAttempts {
		return false
	}
	c.attempts[id] = struct{}{}
	return true
}

func (c *connections) end(id stack.TransportEndpointID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.attempts, id)
}

// connect connects to the server and answers the first packet of the program with the result.
func (c *connections) connect(id stack.TransportEndpointID, first *stack.PacketBuffer, server netip.AddrPort) {
	defer first.DecRef()
	outside, err := c.dial(server)
	if err != nil {
		slog.Debug("cannot connect to a server", "address", server, "error", err)
		c.reject(first, rejectionOf(err))
		c.end(id)
		return
	}
	forwarder := tcp.NewForwarder(c.stack, 0, 1, func(request *tcp.ForwarderRequest) { c.accept(request, outside) })
	if !forwarder.HandlePacket(id, first) { // The packet is invalid.
		outside.Reset()
		c.end(id)
	}
}

// dial connects the host with a server.
func (c *connections) dial(server netip.AddrPort) (*relay.TCP, error) {
	conn, err := c.dialer.DialTCP(context.Background(), "tcp", netip.AddrPort{}, server)
	if err != nil {
		return nil, err
	}
	return relay.NewTCP(conn)
}

// accept establishes the connection to the program and passes the data on in both directions.
func (c *connections) accept(request *tcp.ForwarderRequest, outside *relay.TCP) {
	upload := c.uploads.Begin()
	defer upload.End()
	id := request.ID()
	var events waiter.Queue
	endpoint, err := request.CreateEndpoint(&events)
	request.Complete(false)
	c.end(id)
	if err != nil { // The program does not wait any more.
		slog.Debug("cannot accept a connection", "error", err)
		outside.Reset()
		return
	}
	// The kernel of a program can forget a connection without a packet, for example if the program has ended.
	idle, interval := tcpip.KeepaliveIdleOption(relay.KeepAlive.Idle), tcpip.KeepaliveIntervalOption(relay.KeepAlive.Interval)
	endpoint.SetSockOpt(&idle)
	endpoint.SetSockOpt(&interval)
	endpoint.SetSockOptInt(tcpip.KeepaliveCountOption, relay.KeepAlive.Count)
	endpoint.SocketOptions().SetKeepAlive(true)
	upload.Run(newInside(&events, endpoint), outside)
}
