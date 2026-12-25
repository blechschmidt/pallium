package forward

import (
	"context"
	"log/slog"
	"net"
	"sync"

	"github.com/blechschmidt/pallium/internal/relay"
)

func (p port) listenTCP() (*net.TCPListener, error) {
	config := net.ListenConfig{KeepAliveConfig: relay.KeepAlive}
	config.SetMultipathTCP(false) // The other connection is not able to use several paths.
	listener, err := config.Listen(context.Background(), "tcp4", p.Host.String())
	if err != nil {
		return nil, err
	}
	return listener.(*net.TCPListener), nil
}

// serveTCP passes on connections until the context is cancelled. After that, there are none left.
func (p port) serveTCP(ctx context.Context, listener *net.TCPListener) {
	var connections sync.WaitGroup
	defer connections.Wait()
	attempts := make(chan struct{}, maxAttempts)
	for {
		select {
		case attempts <- struct{}{}:
		case <-ctx.Done():
			return
		}
		conn, err := listener.AcceptTCP()
		if err == nil {
			connections.Go(func() {
				server, err := p.dial(ctx)
				<-attempts
				p.passOn(ctx, relay.TCP{TCPConn: conn}, server, err)
			})
			continue
		}
		<-attempts
		if ctx.Err() != nil {
			return
		}
		slog.Warn("cannot accept a connection", "port", p.LocalForward, "error", err) // too many open files, for example
		pause(ctx)
	}
}

// passOn passes on a connection until it ends. The error says why there is no connection to the server.
func (p port) passOn(ctx context.Context, client relay.TCP, conn net.Conn, err error) {
	if err != nil {
		slog.Debug("cannot pass on a connection", "port", p.LocalForward, "error", err)
		client.Reset() // The client would otherwise think that the server has closed the connection.
		return
	}
	server := relay.TCP{TCPConn: conn.(*net.TCPConn)}
	defer context.AfterFunc(ctx, func() {
		client.Reset()
		server.Reset()
	})()
	relay.Run(client, server)
}
