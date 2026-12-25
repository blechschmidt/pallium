package network

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/nft"
)

func TestSumBacklog(t *testing.T) {
	left := sumBacklog([]socket{{unconfirmed: 101}, {unconfirmed: 1}, {unconfirmed: 0}})
	if want := (backlog{connections: 3, unconfirmed: 103}); left != want || left.data() != 100 {
		t.Errorf("got %+v with %d bytes of data, want %+v", left, left.data(), want)
	}
	if left := sumBacklog(nil); left != (backlog{}) || left.data() != 0 {
		t.Errorf("got %+v without any sockets", left)
	}
}

// TestSocketStates lets a connection go through its states. The first process that ends its direction has to wait until
// the other side has confirmed this.
func TestSocketStates(t *testing.T) {
	client, server := connect(t)
	port := client.LocalAddr().(*net.TCPAddr).AddrPort()
	expect := func(step string, wantState uint8, wantOpen, wantClosing bool) {
		t.Helper()
		sockets, err := listSockets(nft.TCP)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(sockets, func(s socket) bool { return s.local == port })
		if i < 0 {
			t.Fatalf("%s: the socket is missing", step)
		}
		if s := sockets[i]; s.state != wantState || s.isOpen() != wantOpen || s.isClosing() != wantClosing {
			t.Errorf("%s: got the state %d (open: %v, closing: %v), want %d", step, s.state, s.isOpen(), s.isClosing(), wantState)
		}
	}
	expect("connected", unix.BPF_TCP_ESTABLISHED, true, false)
	// The other side has no space for this, so the end does not arrive.
	server.SetReadBuffer(1)
	client.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	for data := make([]byte, 1<<20); ; {
		if _, err := client.Write(data); err != nil {
			break
		}
	}
	client.CloseWrite()
	expect("ended", unix.BPF_TCP_FIN_WAIT1, false, true)
}

// connect returns both ends of a new connection.
func connect(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if client, err = net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr)); err != nil {
		t.Fatal(err)
	}
	if server, err = listener.AcceptTCP(); err != nil {
		t.Fatal(err)
	}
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
	i := slices.IndexFunc(sockets, func(s socket) bool { return s.local == address })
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
	if !AwaitClosing(t.Context(), os.Getpid()) {
		t.Error("A listener counts as a connection.")
	}
	client, server := connect(t)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if AwaitClosing(ctx, os.Getpid()) {
		t.Error("The connection does not count.")
	}
	const delay = 100 * time.Millisecond
	start := time.Now()
	time.AfterFunc(delay, func() {
		client.CloseWrite()
		server.CloseWrite()
	})
	if !AwaitClosing(t.Context(), os.Getpid()) {
		t.Error("The end of the connection does not count.")
	}
	if waited := time.Since(start); waited < delay {
		t.Errorf("The function has only waited for %v.", waited)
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
