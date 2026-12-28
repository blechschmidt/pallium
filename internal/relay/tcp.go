package relay

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// TCP is a connection of the kernel.
type TCP struct {
	conn   *net.TCPConn
	socket syscall.RawConn

	sending  sync.Mutex  // held during Send
	sendErr  error       // the result of the last call of Send
	finished atomic.Bool // whether CloseWrite has been called
}

// NewTCP returns a stream for a connection. If it fails, it closes the connection.
//
// The other side notices an error if the connection ends before CloseWrite, even if the reason is the end of the current
// process. Otherwise, it would mistake the data for complete. Urgent data becomes a regular part of the stream.
func NewTCP(conn *net.TCPConn) (*TCP, error) {
	socket, err := conn.SyscallConn()
	if err == nil {
		var optionErr error
		err = socket.Control(func(fd uintptr) {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_OOBINLINE, 1)
		})
		err = errors.Join(err, optionErr, conn.SetLinger(0))
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &TCP{conn: conn, socket: socket}, nil
}

// Receive implements [Stream].
func (c *TCP) Receive() (data []byte, _ error) {
	var readErr error
	err := c.socket.Read(func(fd uintptr) bool {
		buffer := TakeBuffer()
		var size int
		size, readErr = sysutil.Retry(func() (int, error) { return unix.Read(int(fd), buffer) })
		if readErr == nil && size > 0 {
			data = buffer[:size]
			return true
		}
		ReturnBuffer(buffer)
		return readErr != unix.EAGAIN
	})
	if err := errors.Join(err, readErr); err != nil {
		return nil, err
	}
	if data == nil {
		return nil, c.endReason()
	}
	return data, nil
}

// endReason returns io.EOF if the other side has ended its direction, and otherwise the reason for the interruption.
func (c *TCP) endReason() error {
	if info, err := c.info(); err == nil && info.State != unix.BPF_TCP_CLOSE {
		return io.EOF
	}
	// The kernel reports an interruption only once, so Send may have received the error. It does not wait any more. A broken
	// pipe means that the other side had ended its direction before the interruption.
	c.sending.Lock()
	defer c.sending.Unlock()
	if c.sendErr == nil || errors.Is(c.sendErr, unix.EPIPE) {
		return io.EOF
	}
	return c.sendErr
}

func (c *TCP) info() (info *unix.TCPInfo, infoErr error) {
	err := c.socket.Control(func(fd uintptr) {
		info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	return info, errors.Join(err, infoErr)
}

// Ended implements [Stream].
func (c *TCP) Ended() bool {
	info, err := c.info()
	if err != nil { // The current process has closed the connection.
		return true
	}
	switch info.State {
	case unix.BPF_TCP_CLOSE_WAIT, unix.BPF_TCP_CLOSING, unix.BPF_TCP_LAST_ACK, unix.BPF_TCP_TIME_WAIT, unix.BPF_TCP_CLOSE:
		return true
	}
	return false
}

// AwaitInterruption implements [Stream].
func (c *TCP) AwaitInterruption() (interrupted bool) {
	c.socket.Read(func(fd uintptr) bool {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		ended := err != nil || info.State == unix.BPF_TCP_CLOSE
		interrupted = ended && !c.finished.Load()
		return ended
	})
	return interrupted
}

// Send implements [Stream].
func (c *TCP) Send(data []byte) error {
	c.sending.Lock()
	defer c.sending.Unlock()
	_, c.sendErr = c.conn.Write(data)
	return c.sendErr
}

// CloseWrite implements [Stream]. From now on, the kernel completes the transfer even after the end of the current
// process.
func (c *TCP) CloseWrite() error {
	c.finished.Store(true)
	if err := c.conn.CloseWrite(); err != nil {
		return err
	}
	return c.conn.SetLinger(-1)
}

// Delivered implements [Stream].
func (c *TCP) Delivered() bool {
	info, err := c.info()
	return err != nil || info.State == unix.BPF_TCP_CLOSE || info.Unacked == 0 && info.Notsent_bytes == 0
}

// Reset implements [Stream]. The kernel completes the transfer after CloseWrite, as at the end of the current process.
func (c *TCP) Reset() {
	if c.Delivered() {
		c.conn.SetLinger(0)
	}
	c.conn.Close()
}

// Close implements [Stream]. The other side notices an error if CloseWrite has not been called.
func (c *TCP) Close() error { return c.conn.Close() }
