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
	// requestTimeout is the time in which a client has to send its request.
	requestTimeout = 10 * time.Second
	// acceptDelay is the time between two attempts if the system has run out of files, for example.
	acceptDelay = 100 * time.Millisecond

	pidNamespacePath = "/proc/self/ns/pid"
)

// ErrNotRunning is the reason if a client cannot connect to a session, because its supervisor has ended.
var ErrNotRunning = errors.New("the session is not running")

// action is what a client of a [Socket] wants.
type action string

const (
	// actionStart starts a program. After the response, the client continues with a programRequest.
	actionStart action = "start"
	// actionOpenRoot gives the client the root directory of a set, which is attached to the response.
	actionOpenRoot action = "open root"
	// actionStop ends the session.
	actionStop action = "stop"
)

// The following types are messages between a client that uses a running session and the supervisor.
type (
	// clientRequest is the first message of the client. A file for its PID namespace is attached to it.
	clientRequest struct {
		Action action
		// Index selects the set of namespaces, if the action needs one.
		Index int
	}

	clientResponse struct {
		Error *ipc.Error `json:",omitempty"`
	}
)

// Handler is what a session offers to other processes. Its functions are called by several goroutines.
type Handler struct {
	// Find returns the set of namespaces with an index that a client has sent.
	Find func(index int) (*Namespace, error)
	// Stop requests the end of the session. It must not wait for the end.
	Stop func()
}

// Socket is a Unix socket through which other processes of the same user access a session.
type Socket struct {
	path     string
	listener *net.UnixListener
	handler  Handler
	cancel   context.CancelFunc // makes the clients end that have not sent a request yet
	clients  sync.WaitGroup     // including the goroutine that accepts them
}

// Listen creates a socket at the given path, which must be in a directory that only the current user can write to.
func Listen(path string, handler Handler) (*Socket, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Socket{path: path, handler: handler, cancel: cancel}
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

// serve handles the request of a client.
func (s *Socket) serve(ctx context.Context, conn *ipc.Conn) {
	defer conn.Close()
	conn.SetReceiveDeadline(time.Now().Add(requestTimeout))
	stop := context.AfterFunc(ctx, func() { conn.SetReceiveDeadline(time.Now()) })
	defer stop()
	request, err := receiveRequest(conn)
	if ctx.Err() != nil {
		return // Without an answer, the client knows that the session has ended.
	}
	if err == nil {
		err = s.handle(conn, request)
	}
	if err != nil {
		conn.Send(clientResponse{Error: ipc.NewError(err)})
	}
}

// receiveRequest returns the request of a client, if the client is allowed to use the session.
func receiveRequest(conn *ipc.Conn) (clientRequest, error) {
	peer, err := conn.Peer()
	if err != nil {
		return clientRequest{}, err
	}
	if int(peer.Uid) != os.Getuid() {
		return clientRequest{}, errors.New("the session belongs to another user")
	}
	var request clientRequest
	files, err := conn.Receive(&request, 1)
	if err != nil {
		return clientRequest{}, err
	}
	defer closeAll(files)
	// Programs in a set of namespaces run as the same user. They must not get into another set in this way.
	if own, err := os.Stat(pidNamespacePath); err != nil {
		return clientRequest{}, err
	} else if len(files) != 1 || !isSameFile(files[0], own) {
		return clientRequest{}, errors.New("the session belongs to another PID namespace")
	}
	return request, nil
}

// handle fulfills a request and sends the response, unless it returns an error.
func (s *Socket) handle(conn *ipc.Conn, request clientRequest) error {
	switch request.Action {
	case actionStart:
		namespace, err := s.handler.Find(request.Index)
		if err != nil {
			return err
		}
		file, err := conn.File()
		if err != nil {
			return err
		}
		defer file.Close()
		if conn.Send(clientResponse{}) == nil {
			namespace.connect(file) // If this fails, the client notices that the connection has been closed.
		}
	case actionOpenRoot:
		namespace, err := s.handler.Find(request.Index)
		if err != nil {
			return err
		}
		root, err := namespace.OpenRoot()
		if err != nil {
			return err
		}
		defer root.Close()
		conn.Send(clientResponse{}, root)
	case actionStop:
		conn.Send(clientResponse{}) // This comes first, because the process could end immediately afterwards.
		s.handler.Stop()
	default:
		return fmt.Errorf("the session does not support the request %q", request.Action)
	}
	return nil
}

func isSameFile(file *os.File, want fs.FileInfo) bool {
	info, err := file.Stat()
	return err == nil && os.SameFile(info, want)
}

// Join starts a program in the namespaces of a running session, which are selected by the index. The path is that of
// the socket of the session. The context applies only to the start. Close the result.
func Join(ctx context.Context, path string, index int, program Program) (*Process, error) {
	conn, _, err := requestSession(ctx, path, clientRequest{Action: actionStart, Index: index})
	if err != nil {
		return nil, fmt.Errorf("cannot join the session: %w", err)
	}
	return startProgram(ctx, conn, program)
}

// OpenRoot returns the root directory of the selected namespaces of a running session, see [Namespace.OpenRoot].
func OpenRoot(ctx context.Context, path string, index int) (*os.File, error) {
	conn, files, err := requestSession(ctx, path, clientRequest{Action: actionOpenRoot, Index: index})
	if err != nil {
		return nil, fmt.Errorf("cannot access the files of the session: %w", err)
	}
	conn.Close()
	return files[0], nil
}

// Stop requests the end of a running session. It does not wait for the end.
func Stop(ctx context.Context, path string) error {
	conn, _, err := requestSession(ctx, path, clientRequest{Action: actionStop})
	if err != nil {
		return fmt.Errorf("cannot stop the session: %w", err)
	}
	return conn.Close()
}

// requestSession sends a request to the supervisor of a session. It returns the connection and the files that are
// attached to the response.
func requestSession(ctx context.Context, path string, request clientRequest) (*ipc.Conn, []*os.File, error) {
	var socket net.Conn
	err := withShortPath(path, func(short string) (err error) {
		socket, err = new(net.Dialer).DialContext(ctx, "unix", short)
		return err
	})
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return nil, nil, ErrNotRunning
	case err != nil:
		return nil, nil, err
	}
	conn := ipc.NewConn(socket.(*net.UnixConn))
	files, err := exchange(ctx, conn, request)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, files, nil
}

// exchange sends a request to the supervisor and waits for the answer.
func exchange(ctx context.Context, conn *ipc.Conn, request clientRequest) ([]*os.File, error) {
	namespace, err := os.Open(pidNamespacePath)
	if err != nil {
		return nil, err
	}
	defer namespace.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetReceiveDeadline(time.Now()) })
	defer stop()
	err = conn.Send(request, namespace)
	if err != nil && !errors.Is(err, syscall.EPIPE) {
		return nil, err
	}
	// If the supervisor has rejected the client before the request, sending fails, but the answer contains the reason.
	var response clientResponse
	wantFiles := 0
	if request.Action == actionOpenRoot {
		wantFiles = 1
	}
	files, err := conn.Receive(&response, wantFiles)
	switch {
	case ctx.Err() != nil:
		err = context.Cause(ctx)
	case err == io.EOF:
		err = ErrNotRunning
	case err != nil:
	case response.Error != nil:
		err = response.Error
	case len(files) != wantFiles:
		err = errors.New("the supervisor has sent an invalid answer")
	}
	if err != nil {
		closeAll(files)
		return nil, err
	}
	return files, nil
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
