package netstack

import (
	"io"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/blechschmidt/pallium/internal/relay"
)

// inside is the connection between a program and the stack.
type inside struct {
	*gonet.TCPConn
	endpoint tcpip.Endpoint
	events   *waiter.Queue
	reset    sync.Once
}

func newInside(events *waiter.Queue, endpoint tcpip.Endpoint) *inside {
	return &inside{TCPConn: gonet.NewTCPConn(events, endpoint), endpoint: endpoint, events: events}
}

// Reset implements [relay.Stream].
func (c *inside) Reset() { c.reset.Do(c.endpoint.Abort) }

// WriteTo implements [io.WriterTo]. It passes on what the program sends.
func (c *inside) WriteTo(w io.Writer) (total int64, _ error) {
	entry, readable := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventErr | waiter.EventHUp)
	c.events.EventRegister(&entry)
	defer c.events.EventUnregister(&entry)
	for {
		// The endpoint is locked during this call. If it wrote to the other connection directly and had to wait, the program
		// would not get any answers in the meantime.
		var data collector
		_, err := c.endpoint.Read(&data, tcpip.ReadOptions{})
		switch err.(type) {
		case nil:
			n, err := w.Write(data.buffer[:data.size])
			relay.ReturnBuffer(data.buffer)
			total += int64(n)
			if err != nil {
				return total, err
			}
		case *tcpip.ErrWouldBlock:
			<-readable
		case *tcpip.ErrClosedForReceive:
			return total, nil
		default:
			return total, asError(err)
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

// outside is the connection between the host and a server.
type outside struct{ relay.TCP }

// WriteTo implements [io.WriterTo]. It passes on what the server sends.
func (c outside) WriteTo(w io.Writer) (total int64, _ error) {
	socket, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	for {
		buffer, size, err := receive(socket)
		if err != nil || size == 0 {
			return total, err
		}
		n, err := w.Write(buffer[:size])
		relay.ReturnBuffer(buffer)
		total += int64(n)
		if err != nil {
			return total, err
		}
	}
}

// receive waits for data. At the end of the stream and after an error, there is no buffer.
func receive(socket syscall.RawConn) (buffer []byte, size int, _ error) {
	var readErr error
	err := socket.Read(func(fd uintptr) bool {
		data := relay.TakeBuffer()
		size, readErr = retry(func() (int, error) { return unix.Read(int(fd), data) })
		if readErr == nil && size > 0 {
			buffer = data
			return true
		}
		relay.ReturnBuffer(data)
		return readErr != unix.EAGAIN
	})
	if err != nil {
		return nil, 0, err
	}
	return buffer, size, readErr
}

// retry repeats a system call that has been interrupted by a signal.
func retry[T any](call func() (T, error)) (T, error) {
	for {
		if result, err := call(); err != unix.EINTR {
			return result, err
		}
	}
}
