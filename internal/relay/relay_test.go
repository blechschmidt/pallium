package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// connect returns both ends of a new connection.
func connect(t *testing.T) (client, server TCP) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialed, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	client, server = TCP{dialed.(*net.TCPConn)}, TCP{accepted.(*net.TCPConn)}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

// run connects both results with each other. The channel is closed when Run returns.
func run(t *testing.T) (first, second TCP, ended chan struct{}) {
	t.Helper()
	first, a := connect(t)
	second, b := connect(t)
	first.SetDeadline(time.Now().Add(testTimeout))
	second.SetDeadline(time.Now().Add(testTimeout))
	ended = make(chan struct{})
	go func() {
		defer close(ended)
		Run(a, b)
	}()
	return first, second, ended
}

func expectEnd(t *testing.T, ended chan struct{}) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(testTimeout):
		t.Error("The connections have not ended.")
	}
}

func TestRun(t *testing.T) {
	first, second, ended := run(t)
	data := bytes.Repeat([]byte("0123456789"), 300_000)
	for _, direction := range []struct{ from, to TCP }{{first, second}, {second, first}} {
		go func() {
			direction.from.Write(data)
			direction.from.CloseWrite() // The other direction continues.
		}()
		if got, err := io.ReadAll(direction.to); err != nil || !bytes.Equal(got, data) {
			t.Errorf("got %d of %d bytes (%v)", len(got), len(data), err)
		}
	}
	expectEnd(t, ended)
}

func TestRunReset(t *testing.T) {
	for _, exchange := range []bool{false, true} {
		first, second, ended := run(t)
		if exchange { // One direction has already ended.
			second.CloseWrite()
			if _, err := io.ReadAll(first); err != nil {
				t.Error(err)
			}
		}
		first.Reset()
		if _, err := second.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("got the error %v, want a reset", err)
		}
		expectEnd(t, ended)
	}
}
