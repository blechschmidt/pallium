package netns

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// socketTimeout is much more than anything takes.
const socketTimeout = 20 * time.Second

// serveUnix starts a server that passes each connection to a function, and returns the path of its socket.
func serveUnix(t *testing.T, serve func(conn *net.UnixConn)) (path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "server")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	return path
}

func dialUnix(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(socketTimeout))
	return conn
}

func TestServeOnGuest(t *testing.T) {
	n := startServer(t, "guest")
	provide := func(t *testing.T, target string) (path string, process *Process) {
		t.Helper()
		path = filepath.Join(t.TempDir(), "socket")
		process, err := n.ServeOnGuest(t.Context(), GuestSocket{Path: path, Target: target}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { process.Close() })
		return path, process
	}
	awaitEnd := func(t *testing.T, process *Process) {
		t.Helper()
		select {
		case <-process.Done():
		case <-time.After(socketTimeout):
			t.Fatal("the server does not end")
		}
		if status, err := process.Wait(); err != nil || status != 0 {
			t.Errorf("got the status %#x (%v)", status, err)
		}
	}

	t.Run("data", func(t *testing.T) {
		path, process := provide(t, serveUnix(t, func(conn *net.UnixConn) { io.Copy(conn, conn) }))
		if info, err := os.Stat(path); err != nil || info.Mode() != os.ModeSocket|0o600 {
			t.Errorf("the socket has the mode %v (%v)", info.Mode(), err)
		}
		var clients sync.WaitGroup
		for i := range 10 {
			conn, data := dialUnix(t, path), bytes.Repeat([]byte{byte(i), 1, 2, 3, 4}, 100<<10)
			clients.Go(func() {
				go conn.Write(data)
				got := make([]byte, len(data))
				if n, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, data) {
					t.Errorf("client %d: got %d bytes (%v), and they are wrong", i, n, err)
				}
			})
		}
		clients.Wait()
		conn := dialUnix(t, path)
		if err := process.Signal(unix.SIGHUP); err != nil { // Other signals than SIGTERM have no effect.
			t.Error(err)
		}
		// The server gets only the data.
		if _, _, err := conn.WriteMsgUnix([]byte("data"), unix.UnixRights(0), nil); err != nil {
			t.Fatal(err)
		}
		got, extra := make([]byte, 10), make([]byte, 100)
		if n, extraLength, _, _, err := conn.ReadMsgUnix(got, extra); err != nil || string(got[:n]) != "data" || extraLength > 0 {
			t.Errorf("got %q with %d bytes of control messages (%v)", got[:n], extraLength, err)
		}
		process.Close()
		if n, err := conn.Read(got); n > 0 || err == nil || os.IsTimeout(err) {
			t.Errorf("the connection has survived the end of the server: %d bytes (%v)", n, err)
		}
	})
	t.Run("last answers", func(t *testing.T) {
		answer := bytes.Repeat([]byte("answer"), 10<<10)
		path, _ := provide(t, serveUnix(t, func(conn *net.UnixConn) { conn.Write(answer) }))
		conn := dialUnix(t, path)
		time.Sleep(20 * time.Millisecond)
		for range 5 {
			conn.Write([]byte("further request")) // The server does not exist any more.
		}
		if got, err := io.ReadAll(conn); !bytes.Equal(got, answer) || err != nil && !errors.Is(err, unix.ECONNRESET) {
			t.Errorf("got %d bytes (%v), want %d", len(got), err, len(answer))
		}
	})
	t.Run("end of the client", func(t *testing.T) {
		received := make(chan []byte, 1)
		path, _ := provide(t, serveUnix(t, func(conn *net.UnixConn) {
			data, _ := io.ReadAll(conn)
			received <- data
		}))
		conn := dialUnix(t, path)
		if _, err := conn.Write([]byte("last words")); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if got := <-received; string(got) != "last words" {
			t.Errorf("the server has got %q", got)
		}
	})
	t.Run("missing server", func(t *testing.T) {
		path, _ := provide(t, "/missing/server")
		if n, err := dialUnix(t, path).Read(make([]byte, 1)); n > 0 || err == nil || os.IsTimeout(err) {
			t.Errorf("got %d bytes (%v)", n, err)
		}
	})
	t.Run("SIGTERM", func(t *testing.T) {
		path, process := provide(t, "/missing/server")
		if err := unix.Kill(process.PID, unix.SIGTERM); err != nil {
			t.Fatal(err)
		}
		awaitEnd(t, process)
		if _, err := net.Dial("unix", path); err == nil {
			t.Error("the socket still works")
		}
	})
	t.Run("errors", func(t *testing.T) {
		socket := GuestSocket{Path: filepath.Join(t.TempDir(), "missing", "socket"), Target: "/target"}
		_, err := n.ServeOnGuest(t.Context(), socket, nil)
		if want := "cannot provide a socket on gVisor: listen unix " + socket.Path + ": bind: no such file or directory"; err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %s", err, want)
		}
		if _, err := startServer(t).ServeOnGuest(t.Context(), socket, nil); err == nil || err.Error() != errOnlyOnGuest.Error() {
			t.Errorf("got the error %v without gVisor", err)
		}
	})
}
