package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const testTimeout = 10 * time.Second

var (
	server4 = netip.MustParseAddrPort("192.0.2.80:443")
	server6 = netip.MustParseAddrPort("[2001:db8::80]:443")
)

// The addresses in the format of SOCKS 5.
const (
	address4 = "\x01\xc0\x00\x02\x50\x01\xbb"
	address6 = "\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\x01\xbb"
)

// step is what a proxy receives, and what it answers.
type step struct{ request, answer string }

// startProxy starts a proxy for a single connection. After the steps, it returns everything that it receives until the end
// of the connection through the channel. If the last answer is empty, it does not answer at all.
func startProxy(t *testing.T, steps ...step) (netip.AddrPort, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- err.Error()
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(testTimeout))
		for _, step := range steps {
			request := make([]byte, len(step.request))
			if n, err := io.ReadFull(conn, request); err != nil || string(request) != step.request {
				received <- fmt.Sprintf("got the request %q instead of %q: %v", request[:n], step.request, err)
				return
			}
			io.WriteString(conn, step.answer)
		}
		rest, _ := io.ReadAll(conn)
		received <- string(rest)
	}()
	return listener.Addr().(*net.TCPAddr).AddrPort(), received
}

// startClosingProxy starts a proxy for a single connection, which ends after the last answer.
func startClosingProxy(t *testing.T, steps ...step) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(testTimeout))
		for _, step := range steps {
			request := make([]byte, len(step.request))
			if _, err := io.ReadFull(conn, request); err != nil || string(request) != step.request {
				t.Errorf("got the request %q instead of %q: %v", request, step.request, err)
			}
			io.WriteString(conn, step.answer)
		}
		conn.(*net.TCPConn).CloseWrite()
		io.Copy(io.Discard, conn)
	}()
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

func (s Server) testConnect(t *testing.T, server netip.AddrPort) (*net.TCPConn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	conn, err := s.Connect(ctx, &net.Dialer{}, server)
	if err == nil {
		conn.SetDeadline(time.Now().Add(testTimeout))
		t.Cleanup(func() { conn.Close() })
	}
	return conn, err
}

func basic(credentials string) string { return base64.StdEncoding.EncodeToString([]byte(credentials)) }

// TestConnect checks the messages of all protocols, and that the client reads nothing that belongs to the destination.
func TestConnect(t *testing.T) {
	const greeting = "Hello from the server.\n"
	for _, test := range []struct {
		name   string
		proxy  Server
		server netip.AddrPort
		steps  []step
	}{
		{"SOCKS 5", Server{Protocol: SOCKS5}, server4, []step{
			{"\x05\x01\x00", "\x05\x00"}, {"\x05\x01\x00" + address4, "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"},
		}},
		{"SOCKS 5 with IPv6", Server{Protocol: SOCKS5}, server6, []step{
			{"\x05\x01\x00", "\x05\x00"}, {"\x05\x01\x00" + address6, "\x05\x00\x00" + address6},
		}},
		{"SOCKS 5 with a name in the answer", Server{Protocol: SOCKS5}, server4, []step{
			{"\x05\x01\x00", "\x05\x00"}, {"\x05\x01\x00" + address4, "\x05\x00\x00\x03\x05proxy\x00\x50"},
		}},
		{"SOCKS 5 with a password", Server{Protocol: SOCKS5, Username: "us:er", Password: "p@ss/wörd"}, server4, []step{
			{"\x05\x01\x02", "\x05\x02"}, {"\x01\x05us:er\x0ap@ss/wörd", "\x01\x00"},
			{"\x05\x01\x00" + address4, "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"},
		}},
		{"SOCKS 5 with an empty password", Server{Protocol: SOCKS5, Username: "user"}, server4, []step{
			{"\x05\x01\x02", "\x05\x02"}, {"\x01\x04user\x00", "\x01\x00"},
			{"\x05\x01\x00" + address4, "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"},
		}},
		{"SOCKS 4", Server{Protocol: SOCKS4}, server4, []step{{"\x04\x01\x01\xbb\xc0\x00\x02\x50\x00", "\x00\x5a\x00\x00\x00\x00\x00\x00"}}},
		{"SOCKS 4 with a username", Server{Protocol: SOCKS4, Username: "user"}, server4, []step{
			{"\x04\x01\x01\xbb\xc0\x00\x02\x50user\x00", "\x00\x5a\x01\xbb\xc0\x00\x02\x50"},
		}},
		{"HTTP", Server{Protocol: HTTP}, server4, []step{
			{"CONNECT 192.0.2.80:443 HTTP/1.1\r\nHost: 192.0.2.80:443\r\n\r\n", "HTTP/1.1 200 Connection established\r\n\r\n"},
		}},
		{"HTTP with IPv6", Server{Protocol: HTTP}, server6, []step{{
			"CONNECT [2001:db8::80]:443 HTTP/1.1\r\nHost: [2001:db8::80]:443\r\n\r\n",
			"HTTP/1.1 103 Early Hints\r\nServer: proxy\r\n\r\nHTTP/1.0 200\r\nVia: 1.0 proxy\r\n\r\n",
		}}},
		{"HTTP with a password", Server{Protocol: HTTP, Username: "user", Password: "p:@ss/wörd"}, server4, []step{{
			"CONNECT 192.0.2.80:443 HTTP/1.1\r\nHost: 192.0.2.80:443\r\nProxy-Authorization: Basic " + basic("user:p:@ss/wörd") +
				"\r\n\r\n", "HTTP/1.1 200 OK\n\n",
		}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var size, last uint64
			for _, step := range test.steps {
				last = uint64(len(step.answer))
				size += last
			}
			if want := test.proxy.ReplySize(); size < want || size-last >= want {
				t.Errorf("the size %d of a reply does not fit to answers with %d bytes, of which the last one has %d", want, size, last)
			}
			test.steps[len(test.steps)-1].answer += greeting
			var received <-chan string
			test.proxy.Address, received = startProxy(t, test.steps...)
			conn, err := test.proxy.testConnect(t, test.server)
			if err != nil {
				select {
				case problem := <-received:
					t.Fatal(err, problem)
				case <-time.After(testTimeout):
					t.Fatal(err)
				}
			}
			got := make([]byte, len(greeting))
			if _, err := io.ReadFull(conn, got); err != nil || string(got) != greeting {
				t.Errorf("got %q after the answer of the proxy (%v)", got, err)
			}
			io.WriteString(conn, "Hello from the program.\n")
			conn.CloseWrite()
			if got := <-received; got != "Hello from the program.\n" {
				t.Errorf("the server has received %q", got)
			}
		})
	}
}

// TestConnectErrors checks what a program gets to know if the proxy does not connect it.
func TestConnectErrors(t *testing.T) {
	const password = "secret"
	greeting, credentials := step{"\x05\x01\x00", "\x05\x00"}, step{"\x05\x01\x02", "\x05\x02"}
	socks5 := func(code string) []step {
		return []step{greeting, {"\x05\x01\x00" + address4, "\x05" + code + "\x00\x01"}}
	}
	const connect = "CONNECT 192.0.2.80:443 HTTP/1.1\r\nHost: 192.0.2.80:443\r\n\r\n"
	http := func(answer string) []step { return []step{{connect, answer + "\r\n\r\n"}} }
	for _, test := range []struct {
		name    string
		proxy   Server
		steps   []step
		errno   unix.Errno
		lasting bool
		text    string
	}{
		{"failure", Server{Protocol: SOCKS5}, socks5("\x01"), unix.EHOSTUNREACH, false, "code 1"},
		{"forbidden", Server{Protocol: SOCKS5}, socks5("\x02"), unix.EACCES, false, "does not permit"},
		{"network", Server{Protocol: SOCKS5}, socks5("\x03"), unix.ENETUNREACH, false, "the network"},
		{"host", Server{Protocol: SOCKS5}, socks5("\x04"), unix.EHOSTUNREACH, false, "cannot reach the server"},
		{"refused", Server{Protocol: SOCKS5}, socks5("\x05"), unix.ECONNREFUSED, false, "has refused"},
		{"expired", Server{Protocol: SOCKS5}, socks5("\x06"), unix.EHOSTUNREACH, false, "in time"},
		{"command", Server{Protocol: SOCKS5}, socks5("\x07"), unix.ENETUNREACH, true, "does not support connections"},
		{"address type", Server{Protocol: SOCKS5}, socks5("\x08"), unix.ENETUNREACH, false, "kind of address"},
		{"unknown code", Server{Protocol: SOCKS5}, socks5("\x63"), unix.EHOSTUNREACH, false, "code 99"},
		{"unknown address", Server{Protocol: SOCKS5}, []step{greeting, {"\x05\x01\x00" + address4, "\x05\x00\x00\x02"}}, 0, false, "unknown type 2"},
		{"other version in the answer", Server{Protocol: SOCKS5}, []step{greeting, {"\x05\x01\x00" + address4, "\x04\x00\x00\x01"}}, unix.ENETUNREACH, true, "not a SOCKS 5 proxy"},
		{"no answer to the request", Server{Protocol: SOCKS5}, []step{greeting, {"\x05\x01\x00" + address4, "\x05"}}, unix.EHOSTUNREACH, false, "instead of answering"},
		{"other version", Server{Protocol: SOCKS5}, []step{{greeting.request, "HT"}}, unix.ENETUNREACH, true, "not a SOCKS 5 proxy"},
		{"no answer", Server{Protocol: SOCKS5}, []step{{greeting.request, "\x05"}}, unix.ENETUNREACH, true, "another protocol"},
		{"password required", Server{Protocol: SOCKS5}, []step{{greeting.request, "\x05\xff"}}, unix.EACCES, true, "requires a username"},
		{
			"password not supported", Server{Protocol: SOCKS5, Username: "user", Password: password},
			[]step{{credentials.request, "\x05\xff"}}, unix.EACCES, true, "does not accept a username",
		},
		{
			"wrong password", Server{Protocol: SOCKS5, Username: "user", Password: password},
			[]step{credentials, {"\x01\x04user\x06secret", "\x01\x01"}}, unix.EACCES, true, "this username with this password",
		},
		{
			"long password", Server{Protocol: SOCKS5, Username: "user", Password: strings.Repeat(password, 100)},
			[]step{credentials}, unix.EACCES, true, "too long",
		},

		{"SOCKS 4", Server{Protocol: SOCKS4}, []step{{"\x04\x01\x01\xbb\xc0\x00\x02\x50\x00", "\x00\x5b\x00\x00\x00\x00\x00\x00"}}, unix.EHOSTUNREACH, false, "has failed"},
		{"SOCKS 4 identity", Server{Protocol: SOCKS4}, []step{{"\x04\x01\x01\xbb\xc0\x00\x02\x50\x00", "\x00\x5c\x00\x00\x00\x00\x00\x00"}}, unix.EACCES, true, "username"},
		{"SOCKS 4 other identity", Server{Protocol: SOCKS4}, []step{{"\x04\x01\x01\xbb\xc0\x00\x02\x50\x00", "\x00\x5d\x00\x00\x00\x00\x00\x00"}}, unix.EACCES, true, "username"},
		{"SOCKS 4 other version", Server{Protocol: SOCKS4}, []step{{"\x04\x01\x01\xbb\xc0\x00\x02\x50\x00", "HTTP/1.1"}}, unix.ENETUNREACH, true, "not a SOCKS 4 proxy"},

		{"HTTP forbidden", Server{Protocol: HTTP}, http("HTTP/1.1 403 Forbidden"), unix.EACCES, false, `403 "Forbidden"`},
		{"HTTP redirect", Server{Protocol: HTTP}, http("HTTP/1.1 302 Found\r\nLocation: /"), unix.EACCES, false, `302 "Found"`},
		{"HTTP failure", Server{Protocol: HTTP}, http("HTTP/1.1 503 Service Unavailable"), unix.EHOSTUNREACH, false, `503 "Service Unavailable"`},
		{"HTTP password required", Server{Protocol: HTTP}, http("HTTP/1.1 407 Proxy Authentication Required"), unix.EACCES, true, "requires a username"},
		{
			"HTTP wrong password", Server{Protocol: HTTP, Username: "user", Password: password}, []step{{
				"CONNECT 192.0.2.80:443 HTTP/1.1\r\nHost: 192.0.2.80:443\r\nProxy-Authorization: Basic " + basic("user:"+password) + "\r\n\r\n",
				"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
			}}, unix.EACCES, true, "this username with this password",
		},
		{"other protocol", Server{Protocol: HTTP}, http("SSH-2.0-OpenSSH_9.6"), unix.ENETUNREACH, true, "not an HTTP proxy"},
		{"HTTP 2", Server{Protocol: HTTP}, http("HTTP/2 200 OK"), unix.ENETUNREACH, true, "not an HTTP proxy"},
		{"HTTP invalid status", Server{Protocol: HTTP}, http("HTTP/1.1 OK"), unix.ENETUNREACH, true, "not an HTTP proxy"},
		{"HTTP endless", Server{Protocol: HTTP}, []step{{connect, strings.Repeat("x", maxHeader)}}, unix.ENETUNREACH, true, "not an HTTP proxy"},
		{
			"HTTP long header", Server{Protocol: HTTP}, http("HTTP/1.1 200 OK\r\nVia: " + strings.Repeat("x", maxHeader)), unix.ENETUNREACH, true,
			"not an HTTP proxy",
		},
		{"HTTP incomplete", Server{Protocol: HTTP}, []step{{"CONNECT 192.0.2.80:443 HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\n"}}, unix.EHOSTUNREACH, false, "instead of answering"},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.proxy.Address = startClosingProxy(t, test.steps...)
			_, err := test.proxy.testConnect(t, server4)
			if err == nil {
				t.Fatal("there is a connection")
			}
			var errno unix.Errno
			errors.As(err, &errno)
			details, _ := errors.AsType[*Error](err)
			if errno != test.errno || test.lasting != (details != nil && details.Lasting) || !strings.Contains(err.Error(), test.text) {
				t.Errorf("got the error %v (%v, %+v)", err, errno, details)
			}
			if strings.Contains(err.Error(), password) {
				t.Errorf("the error contains the password: %v", err)
			}
		})
	}
}

// TestFailureEnds checks that the proxy does not have to keep a connection that the client does not use.
func TestFailureEnds(t *testing.T) {
	address, received := startProxy(t, step{"\x05\x01\x00", "\x04\x00"})
	if _, err := (Server{Protocol: SOCKS5, Address: address}).testConnect(t, server4); err == nil {
		t.Fatal("there is a connection")
	}
	select {
	case got := <-received:
		if got != "" {
			t.Errorf("the proxy has also received %q", got)
		}
	case <-time.After(testTimeout / 2):
		t.Error("the client has not closed the connection")
	}
}

func TestConnectIPv6WithSOCKS4(t *testing.T) {
	address, _ := startProxy(t)
	if _, err := (Server{Protocol: SOCKS4, Address: address}).testConnect(t, server6); !errors.Is(err, unix.ENETUNREACH) {
		t.Errorf("got the error %v", err)
	}
}

// TestUnreachableProxy checks that a program does not take the error of the proxy for one of the server.
func TestUnreachableProxy(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr).AddrPort()
	listener.Close()
	_, err = (Server{Protocol: SOCKS5, Address: address}).testConnect(t, server4)
	details, ok := errors.AsType[*Error](err)
	if !ok || !details.Lasting || !errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("got the error %v", err)
	}
	if want := fmt.Sprintf("cannot connect to the proxy socks5://%s: connection refused", address); err.Error() != want {
		t.Errorf("got the error %q, want %q", err, want)
	}
}

// TestExplainDial checks the errors for a proxy that cannot be reached.
func TestExplainDial(t *testing.T) {
	server := Server{Protocol: HTTP, Address: server4}
	wrap := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", err)}
	}
	for err, want := range map[error]struct {
		text  string
		errno unix.Errno
	}{
		wrap(unix.EHOSTUNREACH): {"cannot connect to the proxy http://192.0.2.80:443: no route to host", unix.ENETUNREACH},
		wrap(unix.EACCES):       {"cannot connect to the proxy http://192.0.2.80:443: permission denied", unix.ENETUNREACH},
		wrap(unix.ETIMEDOUT):    {"the proxy http://192.0.2.80:443 does not answer", 0},
		&net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}: {"the proxy http://192.0.2.80:443 does not answer", 0},
		&net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled}:         {"the proxy http://192.0.2.80:443 does not answer", 0},
	} {
		got := server.explainDial(err)
		var errno unix.Errno
		errors.As(got, &errno)
		if details, ok := errors.AsType[*Error](got); !ok || !details.Lasting || got.Error() != want.text || errno != want.errno {
			t.Errorf("got the error %v (%v) for %v, want %s (%v)", got, errno, err, want.text, want.errno)
		}
	}
	if err := wrap(unix.EMFILE); server.explainDial(err) != err {
		t.Error("an error of the own computer has been changed")
	}
}

// TestSilentProxy checks that the context limits the time, and that an error of the system is missing then.
func TestSilentProxy(t *testing.T) {
	for name, test := range map[string]struct {
		steps   []step
		lasting bool
	}{
		"greeting": {nil, true},
		"request":  {[]step{{"\x05\x01\x00", "\x05\x00"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			address, _ := startProxy(t, test.steps...)
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err := Server{Protocol: SOCKS5, Address: address}.Connect(ctx, &net.Dialer{}, server4)
			if passed := time.Since(start); passed > testTimeout/2 {
				t.Errorf("this took %v", passed)
			}
			details, ok := errors.AsType[*Error](err)
			if !ok || details.Lasting != test.lasting || errors.As(err, new(unix.Errno)) {
				t.Errorf("got the error %#v", err)
			}
		})
	}
}

func TestAssociate(t *testing.T) {
	greeting := step{"\x05\x01\x00", "\x05\x00"}
	request := "\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00"
	t.Run("success", func(t *testing.T) {
		address, received := startProxy(t, greeting, step{request, "\x05\x00\x00\x01\x00\x00\x00\x00\x12\x34"})
		conn, relay, err := Server{Protocol: SOCKS5, Address: address}.Associate(t.Context(), &net.Dialer{})
		if err != nil {
			t.Fatal(err)
		}
		if want := netip.AddrPortFrom(address.Addr(), 0x1234); relay != want {
			t.Errorf("got the address %v, want %v", relay, want)
		}
		conn.Close()
		if got := <-received; got != "" {
			t.Errorf("the proxy has also received %q", got)
		}
	})
	refusal := func(code string) []step {
		return []step{greeting, {request, "\x05" + code + "\x00\x01\x00\x00\x00\x00\x00\x00"}}
	}
	for name, test := range map[string]struct {
		proxy Server
		steps []step
		noUDP bool
		errno unix.Errno
		text  string
	}{
		"not supported":     {Server{Protocol: SOCKS5}, refusal("\x07"), true, unix.EACCES, "does not support UDP"},
		"forbidden":         {Server{Protocol: SOCKS5}, refusal("\x02"), true, unix.EACCES, "does not permit UDP"},
		"failure":           {Server{Protocol: SOCKS5}, refusal("\x01"), true, unix.EACCES, "refuses to pass on datagrams (UDP, code 1)"},
		"closed connection": {Server{Protocol: SOCKS5}, []step{greeting, {request, ""}}, true, unix.EACCES, "has closed the connection instead"},
		"incomplete answer": {Server{Protocol: SOCKS5}, []step{greeting, {request, "\x05\x00\x00\x01"}}, true, unix.EACCES, "has closed the connection instead"},
		"without port": {
			Server{Protocol: SOCKS5}, []step{greeting, {request, "\x05\x00\x00\x01\xc6\x33\x64\x0a\x00\x00"}}, false, unix.EACCES, "does not say where",
		},
		"other version": {
			Server{Protocol: SOCKS5}, []step{greeting, {request, "\x04\x00\x00\x01\x00\x00\x00\x00\x12\x34"}}, false, unix.ENETUNREACH, "not a SOCKS 5 proxy",
		},
		"password required": {Server{Protocol: SOCKS5}, []step{{greeting.request, "\x05\xff"}}, false, unix.EACCES, "requires a username"},
		"SOCKS 4":           {Server{Protocol: SOCKS4}, nil, true, unix.EACCES, "does not support UDP"},
		"HTTP":              {Server{Protocol: HTTP}, nil, true, unix.EACCES, "does not support UDP"},
		"known":             {Server{Protocol: SOCKS5, NoUDP: true}, nil, true, unix.EACCES, "does not support UDP"},
	} {
		t.Run(name, func(t *testing.T) {
			test.proxy.Address = startClosingProxy(t, test.steps...)
			_, _, err := test.proxy.Associate(t.Context(), &net.Dialer{})
			details, ok := errors.AsType[*Error](err)
			if !ok || !details.Lasting || details.NoUDP != test.noUDP || !errors.Is(err, test.errno) || !strings.Contains(err.Error(), test.text) {
				t.Errorf("got the error %v (%+v)", err, details)
			}
		})
	}
	t.Run("silent", func(t *testing.T) {
		address, _ := startProxy(t, greeting)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		_, _, err := Server{Protocol: SOCKS5, Address: address}.Associate(ctx, &net.Dialer{})
		if details, ok := errors.AsType[*Error](err); !ok || !details.NoUDP || !strings.Contains(err.Error(), "does not answer the request") {
			t.Errorf("got the error %v", err)
		}
	})
}

func TestRelayAddress(t *testing.T) {
	for _, test := range []struct{ proxy, bound, want string }{
		{"198.51.100.10:1080", "198.51.100.10:5000", "198.51.100.10:5000"},
		{"198.51.100.10:1080", "198.51.100.11:5000", "198.51.100.11:5000"}, // another computer of the same proxy
		{"198.51.100.10:1080", "0.0.0.0:5000", "198.51.100.10:5000"},
		{"198.51.100.10:1080", "10.0.0.1:5000", "198.51.100.10:5000"},
		{"198.51.100.10:1080", "127.0.0.1:5000", "198.51.100.10:5000"},
		{"198.51.100.10:1080", "169.254.1.1:5000", "198.51.100.10:5000"},
		{"198.51.100.10:1080", "[2001:db8::1]:5000", "198.51.100.10:5000"},
		{"10.0.0.2:1080", "10.0.0.1:5000", "10.0.0.1:5000"},
		{"10.0.0.2:1080", "127.0.0.1:5000", "10.0.0.2:5000"},
		{"10.0.0.2:1080", "169.254.1.1:5000", "10.0.0.2:5000"},
		{"10.0.0.2:1080", "198.51.100.10:5000", "198.51.100.10:5000"},
		{"169.254.1.2:1080", "127.0.0.1:5000", "169.254.1.2:5000"},
		{"169.254.1.2:1080", "169.254.1.1:5000", "169.254.1.1:5000"},
		{"127.0.0.1:1080", "127.0.0.2:5000", "127.0.0.2:5000"},
		{"127.0.0.1:1080", "10.0.0.1:5000", "10.0.0.1:5000"},
		{"[2001:db8::1]:1080", "[::]:5000", "[2001:db8::1]:5000"},
		{"[2001:db8::1]:1080", "198.51.100.10:5000", "[2001:db8::1]:5000"},
	} {
		s := Server{Protocol: SOCKS5, Address: netip.MustParseAddrPort(test.proxy)}
		if got := s.relayAddress(netip.MustParseAddrPort(test.bound)); got.String() != test.want {
			t.Errorf("proxy %s, bound address %s: got %v, want %s", test.proxy, test.bound, got, test.want)
		}
	}
	s := Server{Protocol: SOCKS5, Address: netip.MustParseAddrPort("198.51.100.10:1080")}
	if got := s.relayAddress(netip.AddrPortFrom(netip.Addr{}, 5000)); got.String() != "198.51.100.10:5000" {
		t.Errorf("got %v for a proxy that announces a name", got)
	}
}

func TestDatagram(t *testing.T) {
	for address, encoded := range map[netip.AddrPort]string{server4: address4, server6: address6} {
		message := AppendDatagram(nil, address, []byte("data"))
		if want := "\x00\x00\x00" + encoded + "data"; string(message) != want {
			t.Errorf("got the message %q, want %q", message, want)
		}
		if sender, data := ParseDatagram(message); sender != address || string(data) != "data" {
			t.Errorf("got the sender %v and the data %q", sender, data)
		}
		if sender, data := ParseDatagram(AppendDatagram([]byte{}, address, nil)); sender != address || len(data) != 0 {
			t.Errorf("got the sender %v and the data %q of an empty datagram", sender, data)
		}
		for length := range len(message) - len("data") {
			if sender, _ := ParseDatagram(message[:length]); sender.IsValid() {
				t.Errorf("got the sender %v of the incomplete message %q", sender, message[:length])
			}
		}
	}
	for _, message := range []string{
		"\x00\x00\x01" + address4 + "fragment", "\x00\x00\x00\x03\x10name.of.a.server\x00\x50data",
		"\x00\x00\x00\x05an.unknown.kind.of.address\x00\x50data",
	} {
		if sender, _ := ParseDatagram([]byte(message)); sender.IsValid() {
			t.Errorf("got the sender %v of the message %q", sender, message)
		}
	}
	mapped := "\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xc0\x00\x02\x50\x01\xbbdata"
	if sender, _ := ParseDatagram([]byte(mapped)); sender != server4 {
		t.Errorf("got the sender %v for the IPv6 notation of an IPv4 address", sender)
	}
}

func TestProxyURL(t *testing.T) {
	address := netip.MustParseAddrPort("198.51.100.10:1080")
	t.Run("socks_version", func(t *testing.T) {
		for protocol, want := range map[Protocol]string{SOCKS4: "socks4://198.51.100.10:1080", SOCKS5: "socks5://198.51.100.10:1080"} {
			if got := (Server{Protocol: protocol, Address: address}).URL(); got != want {
				t.Errorf("got %s, want %s", got, want)
			}
		}
	})
	t.Run("credentials", func(t *testing.T) {
		for _, test := range []struct{ username, password, want string }{
			{"user", "password", "http://user:password@198.51.100.10:1080"},
			{"user", "", "http://user:@198.51.100.10:1080"},
			{"us:er", "a/b?c#d@e:f%g h", "http://us%3Aer:a%2Fb%3Fc%23d%40e%3Af%25g%20h@198.51.100.10:1080"},
			{"ü", "\"'\\", "http://%C3%BC:%22%27%5C@198.51.100.10:1080"},
			{"", "ignored", "http://198.51.100.10:1080"},
		} {
			got := Server{Protocol: HTTP, Address: address, Username: test.username, Password: test.password}.URL()
			if got != test.want {
				t.Errorf("username %q, password %q: got %s, want %s", test.username, test.password, got, test.want)
			}
		}
		if got := (Server{Protocol: SOCKS4, Address: address, Username: "us/er"}).URL(); got != "socks4://us%2Fer@198.51.100.10:1080" {
			t.Errorf("got %s", got)
		}
	})
	t.Run("ipv6", func(t *testing.T) {
		if got := (Server{Protocol: SOCKS5, Address: server6}).URL(); got != "socks5://[2001:db8::80]:443" {
			t.Errorf("got %s", got)
		}
	})
}

// TestSecrecy checks that a log message cannot contain the credentials by accident.
func TestSecrecy(t *testing.T) {
	proxy := Server{Protocol: SOCKS5, Address: server4, Username: "alice", Password: "secret"}
	type config struct {
		Proxy   Server
		Pointer *Server
	}
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	logger.Info("message", "proxy", proxy, "pointer", &proxy, "config", config{proxy, &proxy})
	texts := []string{log.String()}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		texts = append(texts, fmt.Sprintf(format, proxy), fmt.Sprintf(format, &proxy), fmt.Sprintf(format, config{Proxy: proxy}))
	}
	for _, text := range texts {
		if strings.Contains(text, "alice") || strings.Contains(text, "secret") {
			t.Errorf("the text contains the credentials: %s", text)
		}
	}
}
