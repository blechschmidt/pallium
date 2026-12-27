package netns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/relay"
)

const (
	// maxSocketConnections is the number of connections to a [GuestSocket] that can exist at the same time.
	maxSocketConnections = 64
	// socketBuffer is the number of bytes that a connection passes on at once.
	socketBuffer = 32 << 10
)

// GuestSocket is a socket on gVisor that leads to a server on the host.
type GuestSocket struct {
	// Path is where the programs find the socket. Only the user who provides it can connect.
	Path string
	// Target is the path of the socket of the server. The programs also see this one.
	Target string
}

// ServeOnGuest provides a socket for the programs on gVisor. A process of pallium there accepts their connections, and passes on what
// they send to the server. It ends together with the programs, or as soon as the caller closes the result.
//
// This is necessary if programs also send their identity or open files. gVisor supports this only for its own sockets, and refuses to
// send anything to others then. The server gets only the data.
func (n *Namespace) ServeOnGuest(ctx context.Context, socket GuestSocket, user *User) (*Process, error) {
	return n.Start(ctx, Program{User: user, socket: &socket})
}

// socketServer is what a wrapper runs in place of a program if it has to provide a [GuestSocket].
type socketServer struct {
	stop  func()
	ended chan struct{}
}

func (s *socketServer) signal(syscall.Signal) {}

func (s *socketServer) end() { s.stop() }

func (s *socketServer) wait(<-chan struct{}) programResponse {
	<-s.ended
	return exited(0)
}

// serveSocket is like [wrapper.start], but it provides a socket.
func (w *wrapper) serveSocket(socket GuestSocket) (*startedProgram, error) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket.Path, Net: "unix"})
	if err == nil {
		err = os.Chmod(socket.Path, 0o600)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot provide a socket on gVisor: %w", err)
	}
	// Old releases of gVisor connect a program with its own socket only as long as they have not forgotten the file.
	file, _ := os.OpenFile(socket.Path, unix.O_PATH, 0)

	ctx, cancel := context.WithCancel(context.Background())
	s := &socketServer{ended: make(chan struct{})}
	s.stop = func() {
		cancel()
		listener.Close()
	}
	terminated := make(chan os.Signal, 1)
	signal.Notify(terminated, unix.SIGTERM) // This is how the init process ends everything.
	go func() {
		select {
		case <-terminated:
			s.end()
		case <-ctx.Done():
		}
	}()
	w.reports.Add(1)
	go func() {
		defer close(s.ended)
		defer file.Close() // allows nil
		ignore := func(error) {}
		relay.Accept(ctx, listener.AcceptUnix, maxSocketConnections, ignore, func(client *net.UnixConn, _ func()) {
			passOn(ctx, client, socket.Target)
		})
	}()
	return &startedProgram{program: s, pid: os.Getpid(), directory: "/"}, nil
}

// passOn connects a client with a server until one of them or the context ends.
func passOn(ctx context.Context, client *net.UnixConn, target string) {
	defer client.Close()
	server, err := new(net.Dialer).DialContext(ctx, "unix", target)
	if err != nil {
		return
	}
	defer server.Close()
	defer context.AfterFunc(ctx, func() {
		client.Close()
		server.Close()
	})()
	var answers sync.WaitGroup
	defer answers.Wait()
	answers.Go(func() {
		copyData(client, server)
		client.Close()
	})
	if err := copyData(server, client); err == nil { // Otherwise, the last answers are possibly still on their way.
		server.Close()
	}
}

// copyData passes on data until there is no more. The error says why it cannot be sent.
func copyData(to io.Writer, from io.Reader) error {
	buffer := make([]byte, socketBuffer)
	for {
		n, err := from.Read(buffer)
		if n > 0 {
			if _, err := to.Write(buffer[:n]); err != nil {
				return err
			}
		}
		if err != nil {
			return nil
		}
	}
}

// errOnlyOnGuest is the reason if somebody requests a [GuestSocket] without gVisor.
var errOnlyOnGuest = errors.New("only programs on gVisor need another socket")
