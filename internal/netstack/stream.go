package netstack

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/blechschmidt/pallium/internal/relay"
)

const (
	// sendBufferSize limits the data that the stack keeps for a program that does not read it.
	sendBufferSize = 1 << 20

	// For each piece of data that a program has not received yet, the stack needs several hundred bytes in addition. The
	// size of the buffer does not limit this. After maxPieces small pieces, the stack therefore waits until the program has
	// received all but maxBacklog bytes.
	maxPieces  = 1 << 10
	smallPiece = 1 << 10
	maxBacklog = 4 << 10
)

// errInterrupted is the reason for the end of a connection if the stack has already reported the actual one.
var errInterrupted = errors.New("the connection has been interrupted")

// inside is the connection between a program and the stack. It implements [relay.Stream].
type inside struct {
	endpoint *tcp.Endpoint
	// The channels receive something when it may be possible to continue.
	readable, writable <-chan struct{}
	pieces             int // the number of small pieces since the last check of the backlog

	finished atomic.Bool   // whether CloseWrite has been called
	ending   sync.Once     // for the function end
	closed   chan struct{} // closed by Reset and Close
}

// newInside establishes the connection that a program has requested.
func newInside(request *tcp.ForwarderRequest) (*inside, error) {
	var events waiter.Queue
	created, err := request.CreateEndpoint(&events)
	request.Complete(false)
	if err != nil {
		return nil, asError(err)
	}
	endpoint := created.(*tcp.Endpoint)
	// The kernel of a program can forget a connection without a packet, for example if the program has ended.
	idle, interval := tcpip.KeepaliveIdleOption(relay.KeepAlive.Idle), tcpip.KeepaliveIntervalOption(relay.KeepAlive.Interval)
	endpoint.SetSockOpt(&idle)
	endpoint.SetSockOpt(&interval)
	endpoint.SetSockOptInt(tcpip.KeepaliveCountOption, relay.KeepAlive.Count)
	endpoint.SocketOptions().SetKeepAlive(true)
	endpoint.SocketOptions().SetSendBufferSize(sendBufferSize, true) // Otherwise, the stack would adapt the size.
	register := func(mask waiter.EventMask) <-chan struct{} {
		entry, channel := waiter.NewChannelEntry(mask | waiter.EventErr | waiter.EventHUp)
		events.EventRegister(&entry)
		return channel
	}
	return &inside{
		endpoint: endpoint, readable: register(waiter.ReadableEvents), writable: register(waiter.WritableEvents),
		closed: make(chan struct{}),
	}, nil
}

// Receive implements [relay.Stream].
func (c *inside) Receive() ([]byte, error) {
	for {
		// The endpoint is locked during this call. If it wrote to the other connection directly and had to wait, the program
		// would not get any answers in the meantime.
		var data collector
		_, err := c.endpoint.Read(&data, tcpip.ReadOptions{})
		switch err.(type) {
		case nil:
			return data.buffer[:data.size], nil
		case *tcpip.ErrWouldBlock:
			<-c.readable
		case *tcpip.ErrClosedForReceive:
			// The stack reports an interruption only once, so Send may have received the error.
			if c.state() == tcp.StateError {
				return nil, errInterrupted
			}
			return nil, io.EOF
		default:
			return nil, asError(err)
		}
	}
}

// state returns the state of the connection. While the stack processes a packet, it can confirm the receipt before it
// changes the state, so this waits until the stack has finished.
func (c *inside) state() tcp.EndpointState {
	c.endpoint.LockUser()
	defer c.endpoint.UnlockUser()
	return c.endpoint.EndpointState()
}

// Ended implements [relay.Stream].
func (c *inside) Ended() bool {
	switch c.state() {
	case tcp.StateCloseWait, tcp.StateClosing, tcp.StateLastAck, tcp.StateTimeWait, tcp.StateClose, tcp.StateError:
		return true
	}
	return false
}

// AwaitInterruption implements [relay.Stream].
func (c *inside) AwaitInterruption() bool {
	for {
		state := c.state()
		select {
		case <-c.closed:
			return false
		default:
		}
		if state == tcp.StateClose || state == tcp.StateError {
			return !c.finished.Load()
		}
		select {
		case <-c.readable:
		case <-c.closed:
		}
	}
}

// collector is a writer that takes a buffer as soon as there is data.
type collector struct {
	buffer []byte
	size   int
}

// Write implements [io.Writer].
func (c *collector) Write(data []byte) (int, error) {
	if c.buffer == nil {
		c.buffer = relay.TakeBuffer()
	}
	n := copy(c.buffer[c.size:], data)
	c.size += n
	if n < len(data) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

// Send implements [relay.Stream].
func (c *inside) Send(data []byte) error {
	if len(data) < smallPiece {
		if c.pieces++; c.pieces > maxPieces {
			c.waitForProgram()
			c.pieces = 0
		}
	}
	var rest bytes.Reader
	for len(data) > 0 {
		rest.Reset(data)
		n, err := c.endpoint.Write(&rest, tcpip.WriteOptions{})
		data = data[n:]
		switch err.(type) {
		case nil:
		case *tcpip.ErrWouldBlock:
			<-c.writable
		default:
			return asError(err)
		}
	}
	return nil
}

// waitForProgram waits until the program has received almost everything.
func (c *inside) waitForProgram() {
	c.limitBacklog(maxBacklog)
	defer c.limitBacklog(sendBufferSize)
	for !c.hasSpace() {
		<-c.writable
	}
}

// limitBacklog sets the size of the send buffer. This does not wake up anybody who waits for space.
func (c *inside) limitBacklog(size int64) {
	c.endpoint.LockUser()
	defer c.endpoint.UnlockUser()
	c.endpoint.SocketOptions().SetSendBufferSize(size, false)
}

// hasSpace says whether the send buffer is not full, or the connection has been interrupted.
func (c *inside) hasSpace() bool {
	c.endpoint.LockUser()
	defer c.endpoint.UnlockUser()
	return c.endpoint.Readiness(waiter.WritableEvents) != 0
}

// CloseWrite implements [relay.Stream].
func (c *inside) CloseWrite() error {
	c.finished.Store(true)
	return asError(c.endpoint.Shutdown(tcpip.ShutdownWrite))
}

// Delivered implements [relay.Stream].
func (c *inside) Delivered() bool {
	c.endpoint.LockUser() // Nobody else notices or changes the temporary limit.
	defer c.endpoint.UnlockUser()
	switch c.endpoint.EndpointState() {
	case tcp.StateFinWait1, tcp.StateClosing, tcp.StateLastAck:
		return false // The program has not received the end of the stream yet.
	}
	// The stack does not reveal the size of the backlog, but whether it reaches a limit.
	options := c.endpoint.SocketOptions()
	defer options.SetSendBufferSize(options.GetSendBufferSize(), false)
	options.SetSendBufferSize(1, false)
	return c.endpoint.Readiness(waiter.WritableEvents) != 0
}

// Reset implements [relay.Stream].
func (c *inside) Reset() {
	if c.finished.Load() && !c.Delivered() {
		c.end(c.endpoint.Close) // The stack continues to deliver the data.
	} else {
		c.end(c.endpoint.Abort)
	}
}

// Close implements [relay.Stream].
func (c *inside) Close() error {
	c.end(c.endpoint.Close)
	return nil
}

// end releases the connection in the given way. Only the first call has an effect, because the stack does not permit more.
// The two directions of a connection can end at the same time.
func (c *inside) end(release func()) {
	c.ending.Do(func() {
		close(c.closed) // This comes first, so that AwaitInterruption knows the reason for the end.
		release()
	})
}
