// Package ipc exchanges messages and file descriptors between the processes of pallium.
package ipc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// maxMessage limits the memory that another process can make this one use. The arguments and environment variables
	// of a program can have several megabytes.
	maxMessage = 16 << 20
	headerSize = 4
	// inheritedFD is the file descriptor of the connection in a process that was started with one.
	inheritedFD = 3
)

// sendTimeout is the time in which another process has to read a message if the kernel cannot store it. It keeps a
// process that has been taken over from blocking the others. Tests use a shorter one.
var sendTimeout = 30 * time.Second

// Conn is a connection between two processes on the same system. A message is a JSON object with its length in front of
// it. Files can be attached to it.
//
// Several goroutines can send at the same time, but only one can receive.
type Conn struct {
	socket  *net.UnixConn
	sending sync.Mutex
}

// NewConn returns a connection that uses the given socket. It must be a stream socket.
func NewConn(socket *net.UnixConn) *Conn {
	return &Conn{socket: socket}
}

// Pair creates a connection to a process that will be started. The file has to be the first of its ExtraFiles. Close it
// after the start, because the connection would otherwise not notice the end of the process.
func Pair() (*Conn, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot create a socket pair: %w", err)
	}
	conn, err := FromFile(os.NewFile(uintptr(fds[0]), "socket"))
	if err != nil {
		unix.Close(fds[1])
		return nil, nil, err
	}
	return conn, os.NewFile(uintptr(fds[1]), "socket"), nil
}

// Inherited returns the connection to the process that has started this one with a file from Pair.
func Inherited() (*Conn, error) {
	conn, err := FromFile(os.NewFile(inheritedFD, "socket"))
	if err != nil {
		return nil, fmt.Errorf("this command is for the internal use of pallium: %w", err)
	}
	return conn, nil
}

// FromFile converts a file, which is closed, to a connection.
func FromFile(file *os.File) (*Conn, error) {
	defer file.Close()
	socket, err := net.FileConn(file)
	if err != nil {
		return nil, fmt.Errorf("cannot use the file as a connection: %w", err)
	}
	unixSocket, ok := socket.(*net.UnixConn)
	if !ok {
		socket.Close()
		return nil, errors.New("cannot use the file as a connection: it is not a Unix socket")
	}
	return NewConn(unixSocket), nil
}

// File returns a duplicate of the socket, which can be sent to another process.
func (c *Conn) File() (*os.File, error) { return c.socket.File() }

// Close closes the connection. The other process receives the messages that have already been sent.
func (c *Conn) Close() error { return c.socket.Close() }

// CloseWrite tells the other process that no further messages follow, but keeps receiving its messages.
func (c *Conn) CloseWrite() error { return c.socket.CloseWrite() }

// SetReceiveDeadline makes Receive fail with os.ErrDeadlineExceeded after the given time.
func (c *Conn) SetReceiveDeadline(t time.Time) error { return c.socket.SetReadDeadline(t) }

// Peer returns the process and the user at the other end at the time when the connection was created.
func (c *Conn) Peer() (*unix.Ucred, error) {
	raw, err := c.socket.SyscallConn()
	if err != nil {
		return nil, err
	}
	var credentials *unix.Ucred
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		credentials, optionErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err := errors.Join(err, optionErr); err != nil {
		return nil, fmt.Errorf("cannot determine the user at the other end of the connection: %w", err)
	}
	return credentials, nil
}

// Send sends a message. The files remain open in this process.
func (c *Conn) Send(message any, files ...*os.File) error {
	content, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if len(content) > maxMessage {
		return fmt.Errorf("cannot send a message with %d bytes: %w", len(content), unix.EMSGSIZE)
	}
	data := binary.BigEndian.AppendUint32(make([]byte, 0, headerSize+len(content)), uint32(len(content)))
	data = append(data, content...)
	var rights []byte
	if len(files) > 0 {
		fds := make([]int, len(files))
		for i, file := range files {
			fds[i] = int(file.Fd())
		}
		rights = unix.UnixRights(fds...)
	}

	c.sending.Lock()
	defer c.sending.Unlock()
	c.socket.SetWriteDeadline(time.Now().Add(sendTimeout))
	// The kernel attaches the files to the first byte. The call sends only a part of a large message.
	n, _, err := c.socket.WriteMsgUnix(data, rights, nil)
	if err == nil && n < len(data) {
		if _, err = c.socket.Write(data[n:]); err != nil {
			c.socket.CloseWrite() // The other process could not make sense of further messages.
		}
	}
	if err != nil {
		return fmt.Errorf("cannot send a message to another process of pallium: %w", err)
	}
	return nil
}

// Receive waits for a message and returns the attached files. It fails if there are more files than allowed. The error
// is io.EOF if the other process has closed the connection or has ended.
func (c *Conn) Receive(message any, maxFiles int) ([]*os.File, error) {
	files, err := c.receive(message, maxFiles)
	if err == nil || err == io.EOF {
		return files, err
	}
	for _, file := range files {
		file.Close()
	}
	return nil, fmt.Errorf("cannot receive a message from another process of pallium: %w", err)
}

func (c *Conn) receive(message any, maxFiles int) ([]*os.File, error) {
	var header [headerSize]byte
	var files []*os.File
	rights := make([]byte, unix.CmsgSpace(maxFiles*4))
	if maxFiles == 0 {
		rights = nil
	}
	for received := 0; received < headerSize; {
		n, rightsSize, flags, _, err := c.socket.ReadMsgUnix(header[received:], rights)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
				err = io.EOF
				if received > 0 {
					err = io.ErrUnexpectedEOF
				}
			}
			return files, err
		}
		received += n
		more, err := parseFiles(rights[:rightsSize])
		files = append(files, more...)
		if err != nil {
			return files, err
		}
		if flags&unix.MSG_CTRUNC != 0 || len(files) > maxFiles {
			return files, errors.New("it has too many files")
		}
	}
	size := binary.BigEndian.Uint32(header[:])
	if size > maxMessage {
		return files, fmt.Errorf("it is too long: %d bytes", size)
	}
	content := make([]byte, size)
	if _, err := io.ReadFull(c.socket, content); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return files, err
	}
	return files, json.Unmarshal(content, message)
}

// parseFiles converts the control data of a message to files.
func parseFiles(data []byte) ([]*os.File, error) {
	if len(data) == 0 {
		return nil, nil
	}
	messages, err := unix.ParseSocketControlMessage(data)
	if err != nil {
		return nil, err
	}
	var files []*os.File
	for _, message := range messages {
		fds, err := unix.ParseUnixRights(&message)
		if err != nil {
			return files, err
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "received file"))
		}
	}
	return files, nil
}
