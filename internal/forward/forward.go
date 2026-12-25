package forward

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/relay"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// connectTimeout limits how long a server in the session has to accept a connection.
	connectTimeout = time.Minute
	// maxAttempts limits the number of connections that are being established at the same time, because each needs a
	// thread. Further ones have to wait.
	maxAttempts = 128
	// retryInterval is the pause after an unexpected error.
	retryInterval = time.Second
)

// port is a port of the host that leads to one of the session.
type port struct {
	config.LocalForward
	guest network.Space
}

// Start makes the given ports available until the cleanup. The guest is the network of the session.
func Start(ports []config.LocalForward, guest network.Space, cleanup *sysutil.Cleanup) error {
	for _, forward := range ports {
		if err := (port{forward, guest}).start(cleanup); err != nil {
			return fmt.Errorf("cannot forward the port %s: %w", forward, err)
		}
	}
	return nil
}

func (p port) start(cleanup *sysutil.Cleanup) error {
	var socket io.Closer
	var serve func(ctx context.Context)
	switch p.Protocol {
	case "tcp":
		listener, err := p.listenTCP()
		if err != nil {
			return err
		}
		socket, serve = listener, func(ctx context.Context) { p.serveTCP(ctx, listener) }
	case "udp":
		conn, err := p.listenUDP()
		if err != nil {
			return err
		}
		socket, serve = conn, func(ctx context.Context) { p.serveUDP(ctx, conn) }
	default:
		return fmt.Errorf("the protocol %q is not supported", p.Protocol)
	}
	ctx, end := context.WithCancel(context.Background())
	var serving sync.WaitGroup
	serving.Go(func() { serve(ctx) })
	cleanup.Add(func() error {
		end()
		err := socket.Close()
		serving.Wait() // The sockets in the session would keep its network alive.
		return err
	})
	return nil
}

// dial connects to the server in the session.
func (p port) dial(ctx context.Context) (conn net.Conn, err error) {
	dialer := net.Dialer{Timeout: connectTimeout, KeepAliveConfig: relay.KeepAlive}
	err = p.guest.Do(func() error {
		// This creates the socket on the current thread, because the address does not contain a name.
		conn, err = dialer.DialContext(ctx, p.Protocol+"4", p.Guest.String())
		return err
	})
	return conn, err
}

// pause waits a moment after an unexpected error.
func pause(ctx context.Context) {
	select {
	case <-time.After(retryInterval):
	case <-ctx.Done():
	}
}
