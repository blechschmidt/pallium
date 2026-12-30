package relay

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// maxAttempts limits the number of connections that a [Proxy] establishes at the same time, because each needs a
	// thread. Further ones have to wait.
	maxAttempts = 128
	// retryInterval is the pause after an unexpected error.
	retryInterval = time.Second
)

// Serve runs a function until the cleanup, which cancels the context and closes the socket. The function must return
// then. The cleanup waits for this, because its sockets would keep a network namespace alive.
func Serve(socket io.Closer, serve func(ctx context.Context), cleanup *sysutil.Cleanup) {
	ctx, end := context.WithCancel(context.Background())
	var serving sync.WaitGroup
	serving.Go(func() { serve(ctx) })
	cleanup.Add(func() error {
		end()
		err := socket.Close()
		serving.Wait()
		return err
	})
}

// Pause waits a moment after an unexpected error.
func Pause(ctx context.Context) {
	select {
	case <-time.After(retryInterval):
	case <-ctx.Done():
	}
}

// Accept calls a function for each connection until the context is cancelled and the listener has been closed. After that, none of
// these calls is left. If there are as many as the limit says, further connections have to wait. A call no longer counts as soon as
// it calls its second argument. The last but one function gets to know about errors.
func Accept[Conn any](
	ctx context.Context, accept func() (Conn, error), limit int, report func(error), serve func(conn Conn, release func()),
) {
	var connections sync.WaitGroup
	defer connections.Wait()
	active := make(chan struct{}, limit)
	for {
		select {
		case active <- struct{}{}:
		case <-ctx.Done():
			return
		}
		conn, err := accept()
		if err == nil {
			connections.Go(func() {
				release := sync.OnceFunc(func() { <-active })
				defer release()
				serve(conn, release)
			})
			continue
		}
		<-active
		if ctx.Err() != nil {
			return
		}
		report(err)
		Pause(ctx)
	}
}

// Proxy passes TCP connections on to a server.
type Proxy struct {
	Listener *net.TCPListener
	// Dial opens a connection to the server.
	Dial func(context.Context) (*net.TCPConn, error)
	// Limit is the number of connections that can exist at the same time. Further ones have to wait. If it is zero, there is
	// no limit.
	Limit int
	// Timeout is the time after which a connection ends, even if it is in use. If it is zero, there is no limit.
	Timeout time.Duration
	// Answers keeps track of what the server sends, if it is not nil.
	Answers *Transfers
	Log     *slog.Logger
}

// Serve accepts connections until the context is cancelled and the listener has been closed. After that, there are none
// left.
func (p Proxy) Serve(ctx context.Context) {
	limit := p.Limit
	if limit == 0 {
		limit = maxAttempts
	}
	if p.Answers == nil {
		p.Answers = &Transfers{}
	}
	warn := func(err error) { p.Log.Warn("cannot accept a connection", "error", err) } // too many open files, for example
	Accept(ctx, p.Listener.AcceptTCP, limit, warn, func(client *net.TCPConn, connected func()) {
		if p.Limit > 0 {
			connected = func() {}
		}
		p.serve(ctx, client, connected)
	})
}

// serve connects a client with the server until the connection or the context ends. It calls the function when there is
// nothing to wait for any more except data.
func (p Proxy) serve(ctx context.Context, conn *net.TCPConn, connected func()) {
	if p.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.Timeout)
		defer cancel()
	}
	answer := p.Answers.Begin()
	defer answer.End()
	client, server, err := p.connect(ctx, conn)
	connected()
	if err != nil {
		p.Log.Debug("cannot pass on a connection", "error", err)
		return
	}
	defer context.AfterFunc(ctx, func() {
		client.Close()
		server.Close()
	})()
	answer.Run(server, client)
}

// connect connects a client with the server. If it fails, the client notices an error. Otherwise, it would think that the
// server has accepted the connection and closed it regularly.
func (p Proxy) connect(ctx context.Context, conn *net.TCPConn) (client, server *TCP, err error) {
	if client, err = NewTCP(conn); err != nil {
		return nil, nil, err
	}
	if conn, err = p.Dial(ctx); err == nil {
		server, err = NewTCP(conn)
	}
	if err != nil {
		client.Reset()
		return nil, nil, err
	}
	return client, server, nil
}
