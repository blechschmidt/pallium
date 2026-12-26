package network

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/nft"
)

// own is the current process, which stands for one that passes data on.
var own = RelayOf(Current, os.Getpid())

func TestSumBacklog(t *testing.T) {
	left := sumBacklog([]socket{{unconfirmed: 101}, {unconfirmed: 1}, {unconfirmed: 0}})
	if want := (backlog{connections: 3, unconfirmed: 103}); left != want || left.data() != 100 {
		t.Errorf("got %+v with %d bytes of data, want %+v", left, left.data(), want)
	}
	if left := sumBacklog(nil); left != (backlog{}) || left.data() != 0 {
		t.Errorf("got %+v without any sockets", left)
	}
}

// usePatience changes deliveryPatience until the end of the test.
func usePatience(t *testing.T, patience time.Duration) {
	original := deliveryPatience
	deliveryPatience = patience
	t.Cleanup(func() { deliveryPatience = original })
}

func TestAwait(t *testing.T) {
	const patience = 100 * time.Millisecond
	usePatience(t, patience)
	stalled := backlog{connections: 1, unconfirmed: 100}
	for _, test := range []struct {
		name         string
		find         func(elapsed time.Duration) (backlog, error)
		wantComplete bool
		wantWaiting  time.Duration
	}{
		{"nothing", func(time.Duration) (backlog, error) { return backlog{}, nil }, true, 0},
		{"no progress", func(time.Duration) (backlog, error) { return stalled, nil }, false, patience},
		{"progress", func(elapsed time.Duration) (backlog, error) {
			if elapsed > 3*patience {
				return backlog{}, nil
			}
			return backlog{connections: 1, unconfirmed: uint64(time.Hour - elapsed)}, nil
		}, true, 3 * patience},
		{"progress of a relay", func(elapsed time.Duration) (backlog, error) {
			if elapsed > 3*patience {
				return backlog{}, nil
			}
			return backlog{connections: 1, unconfirmed: 100, relayed: uint64(elapsed / (patience / 2))}, nil
		}, true, 3 * patience},
		{"error", func(time.Duration) (backlog, error) { return stalled, errors.New("the reason") }, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			start := time.Now()
			left, complete := await(t.Context(), func() (backlog, error) { return test.find(time.Since(start)) })
			if waited := time.Since(start); complete != test.wantComplete || waited < test.wantWaiting || waited > test.wantWaiting+5*time.Second {
				t.Errorf("got %v after %v, want %v after %v", complete, waited, test.wantComplete, test.wantWaiting)
			}
			if want := map[bool]backlog{true: {}, false: stalled}[complete]; left != want {
				t.Errorf("got %+v, want %+v", left, want)
			}
		})
	}
}

// isEnd says whether the socket is that of a connection. The local address alone is not enough, because connections of
// other processes with another remote address can have the same one.
func isEnd(s socket, conn *net.TCPConn) bool {
	return s.local == conn.LocalAddr().(*net.TCPAddr).AddrPort() && s.remote == conn.RemoteAddr().(*net.TCPAddr).AddrPort()
}

// findSocket returns the socket of a connection. If it does not exist any more, the result is false.
func findSocket(t *testing.T, conn *net.TCPConn) (socket, bool) {
	t.Helper()
	sockets, err := listSockets(nft.TCP)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(sockets, func(s socket) bool { return isEnd(s, conn) }); i >= 0 {
		return sockets[i], true
	}
	return socket{}, false
}

// fill sends data until the receiver has no space for more, and returns its size.
func fill(sender *net.TCPConn) (size int) {
	for data := make([]byte, 1<<20); ; {
		sender.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		n, _ := sender.Write(data)
		if n == 0 {
			return size
		}
		size += n
	}
}

// TestSocketStates lets a connection go through its states. The first process that ends its direction has to wait until
// the other side has confirmed this.
func TestSocketStates(t *testing.T) {
	client, server := connect(t)
	expect := func(step string, wantState uint8, wantOpen, wantClosing bool) {
		t.Helper()
		var s socket
		for start := time.Now(); s.state != wantState && time.Since(start) < 5*time.Second; time.Sleep(time.Millisecond) {
			s, _ = findSocket(t, client)
		}
		if s.state != wantState || s.isOpen() != wantOpen || s.isClosing() != wantClosing {
			t.Errorf("%s: got the state %d (open: %v, closing: %v), want %d", step, s.state, s.isOpen(), s.isClosing(), wantState)
		}
	}
	expect("connected", unix.BPF_TCP_ESTABLISHED, true, false)
	fill(client)
	expect("full", unix.BPF_TCP_ESTABLISHED, true, false)
	client.CloseWrite()
	expect("ended", unix.BPF_TCP_FIN_WAIT1, false, true)
	server.CloseWrite()
	expect("ended by both", unix.BPF_TCP_CLOSING, false, true)

	client, server = connect(t)
	server.CloseWrite()
	expect("ended by the other side", unix.BPF_TCP_CLOSE_WAIT, true, false)
	fill(client)
	client.CloseWrite()
	expect("ended last", unix.BPF_TCP_LAST_ACK, false, true)
}

// TestSelectClosing lets programs end while the other side does not receive anything.
func TestSelectClosing(t *testing.T) {
	for _, test := range []struct {
		name           string
		client, server bool // whether the side uses Multipath TCP
	}{{"TCP", false, false}, {"Multipath TCP", true, true}, {"Multipath TCP for the client only", true, false}} {
		t.Run(test.name, func(t *testing.T) {
			client, server := connectWith(t, "127.0.0.1:0", test.client, test.server)
			if multipath, err := client.MultipathTCP(); err != nil || multipath != (test.client && test.server) {
				t.Skipf("This system behaves differently: %v (%v)", multipath, err)
			}
			find := func() (backlog, error) {
				own, err := socketsOf(os.Getpid())
				if err != nil {
					return backlog{}, err
				}
				sockets, err := listSockets(nft.TCP)
				closing := selectClosing(sockets, own)
				return sumBacklog(slices.DeleteFunc(closing, func(s socket) bool { return !isEnd(s, client) })), err
			}
			expect := func(step string, want int) {
				t.Helper()
				if left, err := find(); err != nil || left.connections != want {
					t.Errorf("%s: got %+v and the error %v", step, left, err)
				}
			}
			expect("connected", 0)
			size := fill(client)
			expect("full", 0)
			client.Close()
			expect("closed", 1)
			received := make(chan int64, 1)
			const delay = 100 * time.Millisecond
			time.AfterFunc(delay, func() {
				n, _ := io.Copy(io.Discard, server)
				server.Close()
				received <- n
			})
			start := time.Now()
			if left, complete := await(t.Context(), find); !complete {
				t.Errorf("incomplete: %+v", left)
			}
			if waited := time.Since(start); waited < delay {
				t.Errorf("The function has only waited for %v.", waited)
			}
			if got := <-received; got != int64(size) {
				t.Errorf("got %d of %d bytes", got, size)
			}
		})
	}
	t.Run("not accepted", func(t *testing.T) {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		sockets, err := listSockets(nft.TCP)
		if err != nil {
			t.Fatal(err)
		}
		server, remote := listener.Addr().(*net.TCPAddr).AddrPort(), client.LocalAddr().(*net.TCPAddr).AddrPort()
		sockets = slices.DeleteFunc(sockets, func(s socket) bool { return s.local != server || !s.listens() && s.remote != remote })
		if len(sockets) != 2 { // the listener and the connection
			t.Errorf("got %+v", sockets)
		}
		if closing := selectClosing(sockets, nil); len(closing) > 0 {
			t.Errorf("got %+v, although the program can still accept the connection", closing)
		}
	})
}

func TestWatchRelays(t *testing.T) {
	relayed := watchRelays([]Relay{own})
	sender, receiver := connect(t)
	size := fill(sender)
	next := func() uint64 {
		time.Sleep(relayInterval)
		return relayed()
	}
	// stable waits until the result does not change any more. If the kernel of the receiver has a little space left, it only
	// gets something as soon as the kernel of the sender asks for it, which is progress as well.
	stable := func() uint64 {
		t.Helper()
		last := next()
		for start := time.Now(); time.Since(start) < 5*time.Second; {
			got := next()
			if got == last {
				return got
			}
			last = got
		}
		t.Fatal("The result changes all the time, although nobody receives anything.")
		return 0
	}
	before := stable()
	if _, err := io.CopyN(io.Discard, receiver, int64(size/2)); err != nil {
		t.Fatal(err)
	}
	if got := next(); got == before {
		t.Errorf("got %d, although the other side has received something", got)
	}

	fill(sender)
	before = stable()
	connect(t)
	if got := next(); got > before {
		t.Errorf("got %d instead of %d because of a new connection", got, before)
	}
}

// connect returns both ends of a new connection.
func connect(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	return connectWith(t, "127.0.0.1:0", false, false)
}

// connectWith does the same with another address of the server. The last arguments say which side uses Multipath TCP.
func connectWith(t *testing.T, address string, clientMultipath, serverMultipath bool) (client, server *net.TCPConn) {
	t.Helper()
	var config net.ListenConfig
	config.SetMultipathTCP(serverMultipath)
	listener, err := config.Listen(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var dialer net.Dialer
	dialer.SetMultipathTCP(clientMultipath)
	outgoing, err := dialer.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	client, server = outgoing.(*net.TCPConn), incoming.(*net.TCPConn)
	for _, conn := range []*net.TCPConn{client, server} {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		t.Cleanup(func() { conn.Close() })
	}
	return client, server
}

func TestSocketsOf(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	own, err := socketsOf(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	sockets, err := listSockets(nft.TCP)
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr).AddrPort()
	i := slices.IndexFunc(sockets, func(s socket) bool { return s.local == address && s.listens() })
	if i < 0 {
		t.Fatal("The socket is missing.")
	}
	if _, ok := own[sockets[i].inode]; !ok {
		t.Error("The socket does not belong to the current process.")
	}
	if _, ok := own[0]; ok {
		t.Error("The process has a socket that belongs to nobody.")
	}
	if others, err := socketsOf(1 << 30); err != nil || len(others) > 0 {
		t.Errorf("A process that does not exist has the sockets %v (%v).", others, err)
	}
}

// TestAwaitClosing waits for the current process, which stands for a network stack in user space.
func TestAwaitClosing(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if !AwaitClosing(t.Context(), own, true) {
		t.Error("A listener counts as a connection.")
	}
	client, server := connect(t)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if AwaitClosing(ctx, own, false) {
		t.Error("The connection does not count.")
	}
	const delay = 100 * time.Millisecond
	start := time.Now()
	time.AfterFunc(delay, func() {
		client.CloseWrite()
		server.CloseWrite()
	})
	if !AwaitClosing(t.Context(), own, false) {
		t.Error("The end of the connection does not count.")
	}
	if waited := time.Since(start); waited < delay {
		t.Errorf("The function has only waited for %v.", waited)
	}
}

// connectTooOften starts to open a connection to the returned address, which never accepts it, until the end of the test.
func connectTooOften(t *testing.T) netip.AddrPort {
	t.Helper()
	listener, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(listener) })
	if err := unix.Bind(listener, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(listener, 0); err != nil {
		t.Fatal(err)
	}
	name, err := unix.Getsockname(listener)
	if err != nil {
		t.Fatal(err)
	}
	address := net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: name.(*unix.SockaddrInet4).Port}
	first, err := net.Dial("tcp4", address.String())
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	// The queue is full now, so the kernel does not answer.
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		if conn, err := new(net.Dialer).DialContext(ctx, "tcp4", address.String()); err == nil {
			t.Error("There is a connection.")
			conn.Close()
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-ended
	})
	time.Sleep(50 * time.Millisecond)
	return address.AddrPort()
}

// TestAwaitClosingEarly checks for which programs a connection counts that is still being established.
func TestAwaitClosingEarly(t *testing.T) {
	connectTooOften(t)
	if !AwaitClosing(t.Context(), own, false) {
		t.Error("The attempt counts, although the program does not receive anything before it succeeds.")
	}
	short, cancelShort := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelShort()
	if AwaitClosing(short, own, true) {
		t.Error("The attempt does not count.")
	}
}

func TestResetOnExit(t *testing.T) {
	open, otherOpen := connect(t)
	ended, otherEnded := connect(t)
	data := make([]byte, 1000)
	for _, conn := range []*net.TCPConn{open, ended} {
		if _, err := conn.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	ended.CloseWrite()
	if err := ResetOnExit(os.Getpid()); errors.Is(err, unix.EPERM) {
		t.Skip(err) // Some containers do not permit it.
	} else if err != nil {
		t.Fatal(err)
	}
	open.Close() // like the kernel at the end of the process
	ended.Close()
	if _, err := io.ReadAll(otherOpen); !errors.Is(err, unix.ECONNRESET) {
		t.Errorf("The open connection ends with %v, want a reset.", err)
	}
	if got, err := io.ReadAll(otherEnded); err != nil || len(got) != len(data) {
		t.Errorf("got %d of %d bytes and the error %v from the connection that had already ended", len(got), len(data), err)
	}
	if err := ResetOnExit(1 << 30); !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ESRCH) {
		t.Errorf("got the error %v for a process that does not exist", err)
	}
}
