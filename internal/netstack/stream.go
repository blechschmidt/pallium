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
	endpoint tcpip.Endpoint
	// The channels receive something when it may be possible to continue.
	readable, writable <-chan struct{}
	pieces             int // the number of small pieces since the last check of the backlog

	finished atomic.Bool // whether CloseWrite has been called
	abort    sync.Once
	closed   chan struct{} // closed by Reset and Close
	release  func()        // closes this channel
}

func newInside(events *waiter.Queue, endpoint tcpip.Endpoint) *inside {
	register := func(mask waiter.EventMask) <-chan struct{} {
		entry, channel := waiter.NewChannelEntry(mask | waiter.EventErr | waiter.EventHUp)
		events.EventRegister(&entry)
		return channel
	}
	c := &inside{
		endpoint: endpoint, readable: register(waiter.ReadableEvents), writable: register(waiter.WritableEvents),
		closed: make(chan struct{}),
	}
	c.release = sync.OnceFunc(func() { close(c.closed) })
	c.limitBacklog(sendBufferSize)
	return c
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
	if endpoint, ok := c.endpoint.(*tcp.Endpoint); ok {
		endpoint.LockUser()
		defer endpoint.UnlockUser()
	}
	return tcp.EndpointState(c.endpoint.State())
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
		switch c.state() {
		case tcp.StateClose, tcp.StateError:
			return !c.finished.Load()
		}
		select {
		case <-c.readable:
		case <-c.closed:
			return false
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

// limitBacklog sets the size of the send buffer. Without this, the stack would adapt it.
func (c *inside) limitBacklog(size int64) { c.endpoint.SocketOptions().SetSendBufferSize(size, true) }

// hasSpace says whether the send buffer is not full, or the connection has been interrupted.
func (c *inside) hasSpace() bool { return c.endpoint.Readiness(waiter.WritableEvents) != 0 }

// waitForProgram waits until the program has received almost everything.
func (c *inside) waitForProgram() {
	c.limitBacklog(maxBacklog)
	defer c.limitBacklog(sendBufferSize)
	for !c.hasSpace() {
		<-c.writable
	}
}

// CloseWrite implements [relay.Stream].
func (c *inside) CloseWrite() error {
	c.finished.Store(true)
	return asError(c.endpoint.Shutdown(tcpip.ShutdownWrite))
}

// Delivered implements [relay.Stream].
func (c *inside) Delivered() bool {
	switch c.state() {
	case tcp.StateFinWait1, tcp.StateClosing, tcp.StateLastAck:
		return false // The program has not received the end of the stream yet.
	}
	// The stack does not reveal the size of the backlog, but whether it reaches a limit.
	c.limitBacklog(1)
	defer c.limitBacklog(sendBufferSize)
	return c.hasSpace()
}

// Reset implements [relay.Stream].
func (c *inside) Reset() {
	c.abort.Do(c.endpoint.Abort)
	c.release()
}

// Close implements [relay.Stream].
func (c *inside) Close() error {
	c.endpoint.Close()
	c.release()
	return nil
}
