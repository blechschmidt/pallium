package gui

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// connectTimeout limits how long an X server can take to answer. It is generous, because the server can be on another computer.
	connectTimeout = 20 * time.Second
	// resetTimeout limits how long an X server can take to reset itself.
	resetTimeout = 5 * time.Second
)

// The following numbers are those of the X11 protocol, see https://www.x.org/releases/current/doc/xproto/x11protocol.html.
const (
	protocolVersion = 11
	setupRefused    = 0 // the answer to the first message
	setupAccepted   = 1

	requestGetInputFocus = 43
	requestChangeHosts   = 109
	requestListHosts     = 110

	hostInsert = 0
	hostDelete = 1

	familyServerInterpreted = 5 // The server determines what the address means, for example a user.

	responseSize  = 32 // of an event, an error, and the beginning of a reply
	responseError = 0
	responseReply = 1
	eventGeneric  = 35 // the only event with a variable size
	// responseLimit is the maximum number of bytes that follow. A server could announce far more than there is memory.
	responseLimit = 1 << 20

	errorAccess = 10
)

// refusedError is the reason if an X server does not accept a connection because of missing authorization.
type refusedError struct{ reason string }

func (e refusedError) Error() string { return "it refuses the connection: " + e.reason }

// client is a connection to an X server. It supports only the few requests that pallium needs.
type client struct{ conn net.Conn }

// dial connects to an X server. The caller still has to send the first message.
func dial(ctx context.Context, d display) (net.Conn, error) {
	dialer := net.Dialer{Timeout: connectTimeout}
	if !d.isLocal() {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(d.host, strconv.Itoa(firstPort+d.number)))
	}
	var conn net.Conn
	err := sysutil.WithShortPath(d.socket(), func(short string) (err error) {
		conn, err = dialer.DialContext(ctx, "unix", short)
		return err
	})
	if err != nil && d.path == "" { // The file can be missing, for example because a program that cleans up /tmp has removed it.
		if other, otherErr := dialer.DialContext(ctx, "unix", "@"+d.socket()); otherErr == nil {
			return other, nil
		}
	}
	if err != nil {
		var problem *net.OpError
		if errors.As(err, &problem) { // The short path does not mean anything to the user.
			err = problem.Err
		}
		return nil, fmt.Errorf("cannot connect to %s: %w", d.socket(), err)
	}
	return conn, nil
}

// remoteAddress returns the address of the computer to which there is a connection. It is not valid for a Unix socket.
func remoteAddress(conn net.Conn) netip.Addr {
	if address, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return address.AddrPort().Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

// open sends the first message to an X server, with a cookie if there is one. If the server refuses the connection, the error is a
// refusedError. Otherwise, the caller has to close the connection.
func open(ctx context.Context, conn net.Conn, cookie []byte) (_ *client, err error) {
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	defer limit(ctx, conn)()
	method := ""
	if len(cookie) > 0 {
		method = cookieMethod
	}
	order := byte('B')
	if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
		order = 'l'
	}
	message := []byte{order, 0}
	for _, number := range []int{protocolVersion, 0, len(method), len(cookie), 0} {
		message = binary.NativeEndian.AppendUint16(message, uint16(number))
	}
	message = pad(append(message, method...))
	message = pad(append(message, cookie...))
	if _, err := conn.Write(message); err != nil {
		return nil, err
	}
	header := make([]byte, 8)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("cannot read its answer: %w", err)
	}
	body := make([]byte, 4*int(binary.NativeEndian.Uint16(header[6:])))
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, fmt.Errorf("cannot read its answer: %w", err)
	}
	switch header[0] {
	case setupAccepted:
		return &client{conn}, nil
	case setupRefused:
		body = body[:min(len(body), int(header[1]))]
	}
	return nil, refusedError{printable(string(bytes.TrimRight(body, "\x00")))}
}

// duringReset calls a function that connects to an X server. After its last client has gone, a server resets itself. Until it is ready
// again, it closes connections without an answer. The function gets further attempts then. This does not apply to a display that SSH
// forwards, because every attempt could lead to a message in the terminal of the user.
func duringReset(ctx context.Context, server display, connect func() error) (err error) {
	ctx, cancel := context.WithTimeout(ctx, resetTimeout)
	defer cancel()
	sysutil.WaitFor(ctx, interval, func() bool {
		err = connect()
		isReset := errors.Is(err, io.EOF) || errors.Is(err, unix.ECONNRESET) || errors.Is(err, unix.EPIPE)
		return !isReset || !server.isLocal()
	})
	return err
}

// limit ends the communication when the context or the usual time ends. The caller has to call the result.
func limit(ctx context.Context, conn net.Conn) (stop func()) {
	conn.SetDeadline(time.Now().Add(connectTimeout))
	cancel := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	return func() {
		if cancel() {
			conn.SetDeadline(time.Time{})
		}
	}
}

// pad appends null bytes until the length is a multiple of four.
func pad(data []byte) []byte { return append(data, make([]byte, -len(data)&3)...) }

// printable removes everything from the text of a server that could control the terminal of the user.
func printable(text string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "")))
}

func (c *client) close() error { return c.conn.Close() }

// hold keeps the connection open without using it. The caller still has to close it.
func (c *client) hold() {
	go io.Copy(io.Discard, c.conn) // The server informs every client about some events, for example about another keyboard layout.
}

// request sends a request without an answer, or with one, which it returns. In both cases, the server has carried out the request.
func (c *client) request(ctx context.Context, opcode, detail byte, data []byte, hasReply bool) ([]byte, error) {
	defer limit(ctx, c.conn)()
	data = pad(data)
	message := []byte{opcode, detail}
	message = binary.NativeEndian.AppendUint16(message, uint16(1+len(data)/4))
	message = append(message, data...)
	if !hasReply {
		// The server answers in the same order. If there is an error, it comes before the answer to this harmless request.
		message = append(message, requestGetInputFocus, 0)
		message = binary.NativeEndian.AppendUint16(message, 1)
	}
	if _, err := c.conn.Write(message); err != nil {
		return nil, err
	}
	for {
		response := make([]byte, responseSize)
		if _, err := io.ReadFull(c.conn, response); err != nil {
			return nil, err
		}
		if response[0] == responseReply || response[0]&^0x80 == eventGeneric {
			size := binary.NativeEndian.Uint32(response[4:]) // in units of four bytes
			if size > responseLimit/4 {
				return nil, errors.New("the answer of the server is too long")
			}
			further := make([]byte, 4*size)
			if _, err := io.ReadFull(c.conn, further); err != nil {
				return nil, err
			}
			response = append(response, further...)
		}
		switch response[0] {
		case responseReply:
			return response, nil
		case responseError:
			if response[1] == errorAccess {
				return nil, os.NewSyscallError("request", unix.EACCES)
			}
			return nil, fmt.Errorf("the server reports the error %d", response[1])
		}
	}
}

// host is an entry of the list of those who can connect to a server without a cookie.
type host struct {
	family  byte
	address string
}

// userHost returns the entry for a user of the computer on which the server runs.
func userHost(uid int) host {
	return host{familyServerInterpreted, "localuser\x00#" + strconv.Itoa(uid)}
}

// changeHosts adds an entry to the list, or removes it.
func (c *client) changeHosts(ctx context.Context, action byte, h host) error {
	data := binary.NativeEndian.AppendUint16([]byte{h.family, 0}, uint16(len(h.address)))
	_, err := c.request(ctx, requestChangeHosts, action, append(data, h.address...), false)
	return err
}

// hosts returns the list. If the access control is not enabled, everybody can connect, whatever the list contains.
func (c *client) hosts(ctx context.Context) (hosts []host, enabled bool, err error) {
	reply, err := c.request(ctx, requestListHosts, 0, nil, true)
	if err != nil {
		return nil, false, err
	}
	enabled = reply[1] != 0
	for entries := reply[responseSize:]; len(entries) >= 4; {
		length := int(binary.NativeEndian.Uint16(entries[2:]))
		size := 4 + length + -length&3
		if size > len(entries) {
			return nil, false, errors.New("the list of hosts is incomplete")
		}
		hosts = append(hosts, host{entries[0], string(entries[4 : 4+length])})
		entries = entries[size:]
	}
	return hosts, enabled, nil
}
