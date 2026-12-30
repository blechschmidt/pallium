// Package proxy connects to servers through SOCKS and HTTP proxies. It is the client side of these protocols: SOCKS 5
// (RFC 1928 and RFC 1929), SOCKS 4, and the method CONNECT of HTTP (RFC 9110).
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"time"

	"golang.org/x/sys/unix"
)

// Protocol is the protocol of a proxy. The values are the usual schemes in URLs.
type Protocol string

const (
	SOCKS4 Protocol = "socks4"
	SOCKS5 Protocol = "socks5"
	HTTP   Protocol = "http"
)

// Server describes a proxy.
type Server struct {
	Protocol Protocol
	Address  netip.AddrPort
	// Username and Password are sent to the proxy unless the username is empty. SOCKS 4 has no password. String does not
	// return them, so that they do not get into log messages.
	Username, Password string
	// NoUDP says that the proxy is known not to support UDP. Only SOCKS 5 has a command for it.
	NoUDP bool
}

// String returns the protocol and the address of the proxy.
func (s Server) String() string { return string(s.Protocol) + "://" + s.Address.String() }

// GoString is what the format %#v prints.
func (s Server) GoString() string { return s.String() }

// URL returns the proxy in the format that many programs support, including the username and the password.
func (s Server) URL() string {
	u := url.URL{Scheme: string(s.Protocol), Host: s.Address.String()}
	switch {
	case s.Username != "" && s.Protocol == SOCKS4:
		u.User = url.User(s.Username)
	case s.Username != "":
		u.User = url.UserPassword(s.Username, s.Password)
	}
	return u.String()
}

// ReplySize returns the number of bytes that the proxy has sent at least when it is connected with a destination.
func (s Server) ReplySize() uint64 {
	switch s.Protocol {
	case SOCKS4:
		return 8
	case SOCKS5:
		return 2 + 4 + 1 + 2 // the way of authentication, and the result with a name instead of an address
	default:
		return uint64(len("HTTP/1.1 200\n\n"))
	}
}

// Error is the reason why there is no connection to a destination. It wraps the error of the system that a program would
// get without the proxy in the corresponding case. If there is none, the connection would have timed out.
type Error struct {
	message string
	errno   unix.Errno
	// Lasting says that the reason is the proxy itself or the way it is used, and not the destination. Other connections
	// probably fail as well.
	Lasting bool
	// NoUDP says that the proxy does not pass on datagrams. It can still be possible to connect to servers.
	NoUDP bool
}

// Error implements [error].
func (e *Error) Error() string { return e.message }

// Unwrap returns the error of the system.
func (e *Error) Unwrap() error {
	if e.errno == 0 {
		return nil
	}
	return e.errno
}

// failure returns an error that concerns only the destination.
func failure(errno unix.Errno, format string, args ...any) error {
	return &Error{message: fmt.Sprintf(format, args...), errno: errno}
}

// lastingFailure returns an error that probably concerns every destination.
func lastingFailure(errno unix.Errno, format string, args ...any) error {
	return &Error{message: fmt.Sprintf(format, args...), errno: errno, Lasting: true}
}

// Connect opens a connection to a destination. The proxy decides how long this takes, so the context should have a
// deadline.
func (s Server) Connect(ctx context.Context, dialer *net.Dialer, destination netip.AddrPort) (*net.TCPConn, error) {
	return s.open(ctx, dialer, func(conn *net.TCPConn) error {
		switch s.Protocol {
		case SOCKS5:
			if err := s.authenticate(conn); err != nil {
				return err
			}
			code, _, err := s.request(conn, commandConnect, destination)
			if err != nil {
				return s.explainRequest(err)
			}
			return s.explainReply(code)
		case SOCKS4:
			return s.connectSOCKS4(conn, destination)
		case HTTP:
			return s.connectHTTP(conn, destination)
		}
		return fmt.Errorf("unknown proxy protocol %q", s.Protocol)
	})
}

// open connects to the proxy and negotiates with it.
func (s Server) open(ctx context.Context, dialer *net.Dialer, negotiate func(*net.TCPConn) error) (*net.TCPConn, error) {
	conn, err := dialer.DialTCP(ctx, "tcp", netip.AddrPort{}, s.Address)
	if err != nil {
		return nil, s.explainDial(err)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	err = negotiate(conn)
	if !stop() && err == nil { // The deadline remains, so nobody could use the connection.
		err = context.Cause(ctx)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// explainDial returns the error for a proxy that cannot be reached. The program must not think that the reason is the
// destination.
func (s Server) explainDial(err error) error {
	if isTimeout(err) {
		return lastingFailure(0, "the proxy %s does not answer", s)
	}
	var errno unix.Errno
	errors.As(err, &errno)
	switch errno {
	case unix.ECONNREFUSED, unix.ECONNRESET, unix.ENETUNREACH, unix.EHOSTUNREACH, unix.EADDRNOTAVAIL, unix.EACCES, unix.EPERM:
		return lastingFailure(unix.ENETUNREACH, "cannot connect to the proxy %s: %v", s, errno)
	}
	return err // For example, there are too many open files.
}

func isTimeout(err error) bool {
	timeout, ok := errors.AsType[net.Error](err)
	return ok && timeout.Timeout() || errors.Is(err, context.Canceled)
}

// explainNegotiation returns the error for an interruption before the proxy knows the destination.
func (s Server) explainNegotiation(err error) error {
	if isTimeout(err) {
		return lastingFailure(0, "the proxy %s does not answer", s)
	}
	if isInterruption(err) {
		return lastingFailure(unix.ENETUNREACH, "the proxy %s has closed the connection. Perhaps it uses another protocol", s)
	}
	return err
}

// explainRequest returns the error for an interruption after the proxy has got to know the destination.
func (s Server) explainRequest(err error) error {
	if isTimeout(err) {
		return failure(0, "the proxy %s has not answered the request in time", s)
	}
	if isInterruption(err) {
		return failure(unix.EHOSTUNREACH, "the proxy %s has closed the connection instead of answering the request", s)
	}
	return err
}

func isInterruption(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, unix.ECONNRESET) || errors.Is(err, unix.EPIPE)
}
