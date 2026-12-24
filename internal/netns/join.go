package netns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/blechschmidt/pallium/internal/ipc"
)

const (
	// joinTimeout is the time in which a client has to send its request.
	joinTimeout = 10 * time.Second
	// acceptDelay is the time between two attempts if the system has run out of files, for example.
	acceptDelay = 100 * time.Millisecond

	pidNamespacePath = "/proc/self/ns/pid"
)

// errNotRunning is the reason if a client cannot connect, because the supervisor has ended.
var errNotRunning = errors.New("the session is not running")

// The following types are messages between a client that joins a session and the supervisor. After them, the client
// continues with a programRequest.
type (
	// joinRequest selects the set of namespaces. A file for the PID namespace of the client is attached to it.
	joinRequest struct {
		Index int
	}

	joinResponse struct {
		Error *ipc.Error `json:",omitempty"`
	}
)

// Socket is a Unix socket through which other processes of the same user start programs in the namespaces of a session.
type Socket struct {
	path     string
	listener *net.UnixListener
	find     func(index int) (*Namespace, error)
	cancel   context.CancelFunc // makes the clients end that have not sent a request yet
	clients  sync.WaitGroup     // including the goroutine that accepts them
}

// Listen creates a socket at the given path, which must be in a directory that only the current user can write to. The
// function finds a set of namespaces by the index that a client has sent. It is called by several goroutines.
func Listen(path string, find func(index int) (*Namespace, error)) (*Socket, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Socket{path: path, find: find, cancel: cancel}
	err := withShortPath(path, func(short string) (err error) {
		s.listener, err = net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: short})
		return err
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("cannot create the socket %s: %w", path, err)
	}
	s.listener.SetUnlinkOnClose(false) // The short path is not valid any more.
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	s.clients.Go(func() { s.accept(ctx) })
	return s, nil
}

// Close removes the socket. Programs that clients have already started continue to run.
func (s *Socket) Close() error {
	err := s.listener.Close()
	s.cancel()
	s.clients.Wait()
	return errors.Join(err, os.Remove(s.path))
}

func (s *Socket) accept(ctx context.Context) {
	for {
		client, err := s.listener.AcceptUnix()
		switch {
		case errors.Is(err, net.ErrClosed):
			return
		case err != nil:
			time.Sleep(acceptDelay)
		default:
			s.clients.Go(func() { s.serve(ctx, ipc.NewConn(client)) })
		}
	}
}

// serve checks the request of a client and passes the connection on to the init process.
func (s *Socket) serve(ctx context.Context, conn *ipc.Conn) {
	defer conn.Close()
	conn.SetReceiveDeadline(time.Now().Add(joinTimeout))
	stop := context.AfterFunc(ctx, func() { conn.SetReceiveDeadline(time.Now()) })
	defer stop()
	namespace, err := s.admit(conn)
	if ctx.Err() != nil {
		return // Without an answer, the client knows that the session has ended.
	}
	if conn.Send(joinResponse{Error: ipc.NewError(err)}) != nil || err != nil {
		return
	}
	file, err := conn.File()
	if err != nil {
		return
	}
	defer file.Close()
	namespace.connect(file) // If this fails, the client notices that the connection has been closed.
}

// admit returns the namespaces that the client has requested, if the client is allowed to use them.
func (s *Socket) admit(conn *ipc.Conn) (*Namespace, error) {
	peer, err := conn.Peer()
	if err != nil {
		return nil, err
	}
	if int(peer.Uid) != os.Getuid() {
		return nil, errors.New("the session belongs to another user")
	}
	var request joinRequest
	files, err := conn.Receive(&request, 1)
	if err != nil {
		return nil, err
	}
	defer closeAll(files)
	// Programs in a set of namespaces run as the same user. They must not get into another set in this way.
	if own, err := os.Stat(pidNamespacePath); err != nil {
		return nil, err
	} else if len(files) != 1 || !isSameFile(files[0], own) {
		return nil, errors.New("the session belongs to another PID namespace")
	}
	return s.find(request.Index)
}

func isSameFile(file *os.File, want fs.FileInfo) bool {
	info, err := file.Stat()
	return err == nil && os.SameFile(info, want)
}

// Join starts a program in the namespaces of a running session, which are selected by the index. The path is that of
// the socket of the session. The context applies only to the start. Close the result.
func Join(ctx context.Context, path string, index int, program Program) (*Process, error) {
	conn, err := join(ctx, path, index)
	if err != nil {
		return nil, fmt.Errorf("cannot join the session: %w", err)
	}
	return startProgram(ctx, conn, program)
}

// join returns a connection to the init process of the selected set.
func join(ctx context.Context, path string, index int) (*ipc.Conn, error) {
	var socket net.Conn
	err := withShortPath(path, func(short string) (err error) {
		socket, err = new(net.Dialer).DialContext(ctx, "unix", short)
		return err
	})
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return nil, errNotRunning
	case err != nil:
		return nil, err
	}
	conn := ipc.NewConn(socket.(*net.UnixConn))
	if err := requestNamespace(ctx, conn, index); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// requestNamespace sends the request to the supervisor and waits for the answer.
func requestNamespace(ctx context.Context, conn *ipc.Conn, index int) error {
	namespace, err := os.Open(pidNamespacePath)
	if err != nil {
		return err
	}
	defer namespace.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetReceiveDeadline(time.Now()) })
	defer stop()
	err = conn.Send(joinRequest{Index: index}, namespace)
	if err != nil && !errors.Is(err, syscall.EPIPE) {
		return err
	}
	// If the supervisor has rejected the client before the request, sending fails, but the answer contains the reason.
	var response joinResponse
	_, err = conn.Receive(&response, 0)
	switch {
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case err == io.EOF:
		return errNotRunning
	case err != nil:
		return err
	default:
		return response.Error.Err()
	}
}

// withShortPath calls a function with another path for the same file. The kernel limits the path of a socket to 107
// bytes, but the directories of the sessions can have longer ones.
func withShortPath(path string, f func(short string) error) error {
	directory, err := openPath(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return f(filepath.Join(descriptorPath(directory), filepath.Base(path)))
}
