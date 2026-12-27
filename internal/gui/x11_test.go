package gui

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// xServer is an X server that only knows what the client in this package can do.
type xServer struct {
	cookie string // necessary for a connection, unless it is empty
	// before contains packets that the server sends before its answers.
	before []byte
	// code is that of the error that the server reports for every request that changes something. If it is zero, there is none.
	code byte
	// resets is the number of connections that the server closes at the beginning, as if it reset itself.
	resets int

	hosts []host
	open  bool // Everybody can connect.
}

var order = binary.NativeEndian

func padded(length int) int { return length + -length&3 }

// serve communicates with a single client and returns the reason for its end.
func (s *xServer) serve(conn net.Conn) error {
	defer conn.Close()
	header := make([]byte, 12)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	orders := map[byte]binary.ByteOrder{'l': binary.LittleEndian, 'B': binary.BigEndian}
	if order := orders[header[0]]; order == nil || order.Uint16(header[2:]) != 11 {
		return errors.New("wrong byte order or version")
	}
	nameLength, dataLength := int(order.Uint16(header[6:])), int(order.Uint16(header[8:]))
	body := make([]byte, padded(nameLength)+padded(dataLength))
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	name, data := string(body[:nameLength]), string(body[padded(nameLength):][:dataLength])
	if s.cookie != "" && (name != cookieMethod || data != s.cookie) {
		reason := "Authorization \x1b[31mrequired"
		if name != "" {
			reason = "Invalid cookie"
		}
		size := padded(len(reason)) // What follows the reason does not mean anything.
		answer := order.AppendUint16([]byte{0, byte(len(reason)), 11, 0, 0, 0}, uint16(size/4))
		_, err := conn.Write(append(answer, (reason + "???")[:size]...))
		return err
	}
	answer := order.AppendUint16([]byte{1, 0, 11, 0, 0, 0}, 50)
	if _, err := conn.Write(append(answer, make([]byte, 200)...)); err != nil {
		return err
	}
	for {
		request := make([]byte, 4)
		if _, err := io.ReadFull(conn, request); err != nil {
			return err
		}
		data := make([]byte, 4*int(order.Uint16(request[2:]))-4)
		if _, err := io.ReadFull(conn, data); err != nil {
			return err
		}
		if err := s.answer(conn, request[0], request[1], data); err != nil {
			return err
		}
	}
}

func (s *xServer) answer(conn net.Conn, opcode, detail byte, data []byte) error {
	reply := make([]byte, 32)
	reply[0] = 1
	switch opcode {
	case 43: // GetInputFocus
	case 109: // ChangeHosts
		h := host{data[0], string(data[4:][:order.Uint16(data[2:])])}
		if s.code != 0 {
			reply[0], reply[1] = 0, s.code
			break
		}
		s.hosts = slices.DeleteFunc(s.hosts, func(other host) bool { return other == h })
		if detail == 0 {
			s.hosts = append(s.hosts, h)
		}
		return nil
	case 110: // ListHosts
		if !s.open {
			reply[1] = 1
		}
		for _, h := range s.hosts {
			reply = order.AppendUint16(append(reply, h.family, 0), uint16(len(h.address)))
			reply = append(reply, pad([]byte(h.address))...)
		}
		order.PutUint32(reply[4:], uint32(len(reply)-32)/4)
	default:
		return errors.New("unknown request")
	}
	_, err := conn.Write(append(s.before, reply...))
	return err
}

// listen makes the server available at a path. The result contains the reason for the end of each connection.
func (s *xServer) listen(t *testing.T, path string) <-chan error {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	ends := make(chan error, 10)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if s.resets > 0 {
				s.resets--
				conn.Close()
				continue
			}
			go func() { ends <- s.serve(conn) }()
		}
	}()
	return ends
}

func TestOpen(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "X0")
	s := &xServer{cookie: "secret"}
	ends := s.listen(t, socket)
	server := display{path: socket}
	for cookie, want := range map[string]string{"": "Authorization  [31mrequired", "wrong": "Invalid cookie", "secret": ""} {
		c, err := connect(t.Context(), server, []byte(cookie))
		if want == "" {
			if err != nil {
				t.Errorf("cannot connect with the cookie: %v", err)
				continue
			}
			if err := c.close(); err != nil {
				t.Error(err)
			}
		} else if refused := (refusedError{}); !errors.As(err, &refused) || refused.reason != want {
			t.Errorf("got the error %v with the cookie %q, want %q", err, cookie, want)
		}
		if err := <-ends; err != nil && err != io.EOF {
			t.Errorf("the server has got something wrong: %v", err)
		}
	}
	s.cookie = ""
	if err := try(t.Context(), server, nil); err != nil {
		t.Errorf("cannot connect without a cookie: %v", err)
	}
}

// answerWith returns a connection at whose other end somebody sends the given data, and then ends or does nothing more.
func answerWith(t *testing.T, data []byte, ends bool) net.Conn {
	t.Helper()
	conn, other := net.Pipe()
	t.Cleanup(func() { other.Close() })
	go func() {
		other.Read(make([]byte, 100))
		other.Write(data)
		if ends {
			other.Close()
		}
	}()
	return conn
}

func TestOpenFailures(t *testing.T) {
	refused := order.AppendUint16([]byte{0, 200, 11, 0, 0, 0}, 1)
	for name, test := range map[string]struct {
		answer []byte
		want   string
	}{
		"nothing":                {nil, "cannot read its answer: EOF"},
		"incomplete header":      {[]byte{1, 0, 11}, "cannot read its answer: unexpected EOF"},
		"incomplete information": {order.AppendUint16([]byte{1, 0, 11, 0, 0, 0}, 2), "cannot read its answer: EOF"},
		"wrong length":           {append(refused, "no\x00\x00"...), "it refuses the connection: no"},
		"further authentication": {append(order.AppendUint16([]byte{2, 0, 0, 0, 0, 0}, 1), "more"...), "it refuses the connection: more"},
	} {
		conn := answerWith(t, test.answer, true)
		if _, err := open(t.Context(), conn, nil); err == nil || err.Error() != test.want {
			t.Errorf("%s: got the error %v, want %q", name, err, test.want)
		}
		if _, err := conn.Read(make([]byte, 1)); err != io.ErrClosedPipe {
			t.Errorf("%s: the connection is still open: %v", name, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := open(ctx, answerWith(t, []byte{1}, false), nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("got the error %v from a server that does not answer", err)
	}
	if waited := time.Since(start); waited > connectTimeout/2 {
		t.Errorf("waited %v after the end of the context", waited)
	}
}

func TestDuringReset(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "X0")
	(&xServer{resets: 3}).listen(t, socket)
	local := display{path: socket}
	if err := duringReset(t.Context(), local, func() error { return try(t.Context(), local, nil) }); err != nil {
		t.Errorf("cannot connect after the reset: %v", err)
	}

	refused := refusedError{"no"}
	for name, test := range map[string]struct {
		server   display
		err      error
		attempts int
	}{
		"success":        {local, nil, 1},
		"refusal":        {local, refused, 1},
		"always closed":  {local, fmt.Errorf("the answer: %w", io.EOF), int(resetTimeout / interval)},
		"another server": {display{host: "localhost"}, io.EOF, 1}, // possibly a connection of SSH
	} {
		synctest.Test(t, func(t *testing.T) {
			attempts := 0
			err := duringReset(t.Context(), test.server, func() error { attempts++; return test.err })
			if err != test.err || attempts < test.attempts || attempts > test.attempts+1 {
				t.Errorf("%s: got the error %v after %d attempts, want %v after %d", name, err, attempts, test.err, test.attempts)
			}
		})
	}
}

// fakeConn is a connection that only has a deadline and an address.
type fakeConn struct {
	net.Conn
	deadline time.Time
	address  net.Addr
}

func (c *fakeConn) SetDeadline(deadline time.Time) error { c.deadline = deadline; return nil }

func (c *fakeConn) RemoteAddr() net.Addr { return c.address }

func TestLimit(t *testing.T) {
	conn := new(fakeConn)
	stop := limit(t.Context(), conn)
	if rest := time.Until(conn.deadline); rest <= connectTimeout/2 || rest > connectTimeout {
		t.Errorf("the communication ends in %v", rest)
	}
	if stop(); !conn.deadline.IsZero() {
		t.Errorf("the deadline %v applies to everything that follows", conn.deadline)
	}
}

func TestRemoteAddress(t *testing.T) {
	for _, test := range []struct {
		address net.Addr
		want    netip.Addr
	}{
		{&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 6000}, netip.MustParseAddr("192.0.2.1")},
		{&net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 6000, Zone: "eth0"}, netip.MustParseAddr("fe80::1")},
		{&net.UnixAddr{Name: "/tmp/.X11-unix/X0", Net: "unix"}, netip.Addr{}},
	} {
		if got := remoteAddress(&fakeConn{address: test.address}); got != test.want {
			t.Errorf("got %v for %v, want %v", got, test.address, test.want)
		}
	}
}

func TestDial(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "X0")
	_, err := dial(t.Context(), display{path: missing})
	if want := "cannot connect to " + missing + ": connect: no such file or directory"; err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %q", err, want)
	}
	_, err = dial(t.Context(), display{path: missing + "/X0"})
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got the error %v for a missing directory", err)
	}

	long := filepath.Join(t.TempDir(), strings.Repeat("long", 30))
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(long)
	new(xServer).listen(t, "X0")
	if err := try(t.Context(), display{path: filepath.Join(long, "X0")}, nil); err != nil {
		t.Errorf("cannot connect to a socket with a long path: %v", err)
	}

	// Usually, the socket also has a name that does not depend on the file system.
	const number = 1 << 30
	server := display{number: number + os.Getpid()}
	new(xServer).listen(t, "@"+server.socket())
	if err := try(t.Context(), server, nil); err != nil {
		t.Errorf("cannot connect without a file: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	if port < firstPort {
		t.Skipf("the port %d is not one of an X server", port)
	}
	conn, err := dial(t.Context(), display{host: "127.0.0.1", number: port - firstPort})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := remoteAddress(conn).String(); got != "127.0.0.1" {
		t.Errorf("got the address %s", got)
	}
}

func TestHosts(t *testing.T) {
	other := host{family: 0, address: "\xc0\x00\x02\x01"}
	event, further := make([]byte, 32), make([]byte, 32+8)
	event[0] = 12
	further[0] = eventGeneric
	order.PutUint32(further[4:], 2)
	// start returns a connection to a server.
	start := func(s *xServer) *client {
		t.Helper()
		socket := filepath.Join(t.TempDir(), "X0")
		s.listen(t, socket)
		c, err := connect(t.Context(), display{path: socket}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.close() })
		return c
	}
	check := func(c *client, wantEnabled bool, want ...host) {
		t.Helper()
		if got, enabled, err := c.hosts(t.Context()); err != nil || !slices.Equal(got, want) || enabled != wantEnabled {
			t.Errorf("got the hosts %q (enabled: %v, error: %v), want %q (enabled: %v)", got, enabled, err, want, wantEnabled)
		}
	}
	jane := userHost(1000)
	if want := (host{5, "localuser\x00#1000"}); jane != want {
		t.Errorf("got the entry %q for a user, want %q", jane, want)
	}
	c := start(&xServer{hosts: []host{other}, before: slices.Concat(event, further)})
	check(c, true, other)
	if err := c.changeHosts(t.Context(), hostInsert, jane); err != nil {
		t.Error(err)
	}
	check(c, true, other, jane)
	if err := c.changeHosts(t.Context(), hostDelete, jane); err != nil {
		t.Error(err)
	}
	check(c, true, other)
	check(start(&xServer{open: true}), false)
	incomplete := make([]byte, responseSize+8)
	incomplete[0] = responseReply
	order.PutUint32(incomplete[4:], 2)
	order.PutUint16(incomplete[responseSize+2:], 5)
	if hosts, _, err := (&client{answerWith(t, incomplete, false)}).hosts(t.Context()); err == nil || err.Error() != "the list of hosts is incomplete" {
		t.Errorf("got %q (%v) from an incomplete list", hosts, err)
	}
	order.PutUint32(incomplete[4:], responseLimit/4+1)
	if _, _, err := (&client{answerWith(t, incomplete, false)}).hosts(t.Context()); err == nil || err.Error() != "the answer of the server is too long" {
		t.Errorf("got the error %v for a huge list", err)
	}
	for code, want := range map[byte]string{errorAccess: "request: permission denied", 2: "the server reports the error 2"} {
		err := start(&xServer{code: code}).changeHosts(t.Context(), hostInsert, jane)
		if err == nil || err.Error() != want {
			t.Errorf("got the error %v for the code %d, want %q", err, code, want)
		}
	}
}
