package relay

import (
	"sync"
	"syscall"
)

// buffer is large enough for every datagram. Streams are faster if they pass on more data at once.
type buffer [128 << 10]byte

var unused = sync.Pool{New: func() any { return new(buffer) }}

// TakeBuffer returns a buffer. Return it with [ReturnBuffer] as soon as possible. Most connections are idle, and those
// must not occupy memory.
func TakeBuffer() []byte { return unused.Get().(*buffer)[:] }

// ReturnBuffer makes a buffer available again, even if only its first part is given.
func ReturnBuffer(b []byte) { unused.Put((*buffer)(b[:cap(b)])) }

// Receive waits until a socket is readable. The function reads from it, and returns false if there was nothing to read.
// The buffer is only valid during this call. Closing the socket waits for the function as well, so it must not take long.
func Receive(socket syscall.Conn, read func(fd int, buffer []byte) bool) error {
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	return raw.Read(func(fd uintptr) bool {
		buffer := TakeBuffer()
		defer ReturnBuffer(buffer)
		return read(int(fd), buffer)
	})
}
