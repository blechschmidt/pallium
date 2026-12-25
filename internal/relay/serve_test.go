package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

// TestServe checks that the cleanup closes the socket, and then waits until nobody uses it any more.
func TestServe(t *testing.T) {
	var steps []string
	closed, errClose := make(chan struct{}), errors.New("cannot close the socket")
	cleanup := &sysutil.Cleanup{}
	Serve(closeFunc(func() error {
		steps = append(steps, "closed")
		close(closed)
		return errClose
	}), func(ctx context.Context) {
		<-ctx.Done()
		<-closed
		time.Sleep(50 * time.Millisecond)
		steps = append(steps, "ended")
	}, cleanup)
	if err := cleanup.Run(); !errors.Is(err, errClose) {
		t.Errorf("got the error %v", err)
	}
	if got := fmt.Sprint(steps); got != "[closed ended]" {
		t.Errorf("got the steps %s", got)
	}
}

// newListener returns a listener on the loopback interface until the end of the test.
func newListener(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

// dialEcho starts a server that sends everything back, and returns a function that opens a connection to it.
func dialEcho(t *testing.T) func(context.Context) (*net.TCPConn, error) {
	t.Helper()
	server := newListener(t)
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return func(context.Context) (*net.TCPConn, error) {
		return net.DialTCP("tcp", nil, server.Addr().(*net.TCPAddr))
	}
}

// TestProxyTimeout checks that a client cannot occupy a connection forever.
func TestProxyTimeout(t *testing.T) {
	const timeout = 200 * time.Millisecond
	listener, cleanup := newListener(t), &sysutil.Cleanup{}
	defer cleanup.Run()
	proxy := Proxy{Listener: listener, Dial: dialEcho(t), Limit: 1, Timeout: timeout, Log: slog.Default()}
	Serve(listener, proxy.Serve, cleanup)
	for range 2 {
		start := time.Now()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(start.Add(10 * time.Second))
		conn.Write([]byte("x"))
		if _, err := conn.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) || time.Since(start) < timeout {
			t.Errorf("got the error %v after %v", err, time.Since(start))
		}
	}
}

// TestProxyLimit checks how many connections can exist at the same time.
func TestProxyLimit(t *testing.T) {
	dial := dialEcho(t)
	for limit, count := range map[int]int{2: 2, 0: maxAttempts + 1} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			listener, cleanup := newListener(t), &sysutil.Cleanup{}
			defer cleanup.Run()
			proxy := Proxy{Listener: listener, Dial: dial, Limit: limit, Log: slog.Default()}
			Serve(listener, proxy.Serve, cleanup)

			// open opens a connection. The result says whether the server gets what it sends.
			open := func() (conn net.Conn, answered func(time.Duration) bool) {
				conn, err := net.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				conn.Write([]byte("x"))
				return conn, func(timeout time.Duration) bool {
					conn.SetReadDeadline(time.Now().Add(timeout))
					_, err := conn.Read(make([]byte, 1))
					if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Error(err)
					}
					return err == nil
				}
			}
			var last net.Conn
			for i := range count {
				conn, answered := open()
				if !answered(10 * time.Second) {
					t.Fatalf("The connection %d does not work.", i)
				}
				last = conn
			}
			if limit == 0 {
				return
			}
			_, answered := open()
			if answered(200 * time.Millisecond) {
				t.Error("There are more connections than permitted.")
			}
			last.Close()
			if !answered(10 * time.Second) {
				t.Error("The connection does not work after the end of another one.")
			}
		})
	}
}
