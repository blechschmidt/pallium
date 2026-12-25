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
	Log     *slog.Logger
}

// Serve accepts connections until the context is cancelled and the listener has been closed. After that, there are none
// left.
func (p Proxy) Serve(ctx context.Context) {
	var connections sync.WaitGroup
	defer connections.Wait()
	limit := p.Limit
	if limit == 0 {
		limit = maxAttempts
	}
	active := make(chan struct{}, limit)
	for {
		select {
		case active <- struct{}{}:
		case <-ctx.Done():
			return
		}
		client, err := p.Listener.AcceptTCP()
		if err == nil {
			connections.Go(func() {
				end := sync.OnceFunc(func() { <-active })
				defer end()
				ctx := ctx
				if p.Timeout > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, p.Timeout)
					defer cancel()
				}
				server, err := p.Dial(ctx)
				if p.Limit == 0 {
					end()
				}
				p.passOn(ctx, TCP{client}, server, err)
			})
			continue
		}
		<-active
		if ctx.Err() != nil {
			return
		}
		p.Log.Warn("cannot accept a connection", "error", err) // too many open files, for example
		Pause(ctx)
	}
}

// passOn passes a connection on until it ends. The error says why there is no connection to the server.
func (p Proxy) passOn(ctx context.Context, client TCP, conn *net.TCPConn, err error) {
	if err != nil {
		p.Log.Debug("cannot pass on a connection", "error", err)
		client.Reset() // The client would otherwise think that the server has closed the connection.
		return
	}
	server := TCP{conn}
	defer context.AfterFunc(ctx, func() {
		client.Reset()
		server.Reset()
	})()
	Run(client, server)
}
