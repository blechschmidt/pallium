package forward

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/relay"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// connectTimeout limits how long a server in the session has to accept a connection.
const connectTimeout = time.Minute

// finishTimeout limits how long clients can still receive data after the end of the servers.
const finishTimeout = 10 * time.Second

// port is a port of the host that leads to one of the session.
type port struct {
	config.LocalForward
	guest   network.Space
	answers *relay.Transfers
}

// Start makes the given ports available until the cleanup. The guest is the network of the session. If the servers have
// already ended before the cleanup, the clients still get everything from them.
func Start(ports []config.LocalForward, guest network.Space, cleanup *sysutil.Cleanup) error {
	answers := &relay.Transfers{}
	for _, forward := range ports {
		if err := (port{forward, guest, answers}).start(cleanup); err != nil {
			return fmt.Errorf("cannot forward the port %s: %w", forward, err)
		}
	}
	cleanup.Add(func() error {
		ctx, cancel := context.WithTimeout(context.Background(), finishTimeout)
		defer cancel()
		if !answers.Complete(ctx) {
			slog.Warn("Clients of forwarded ports have not received everything that the programs have sent.")
		}
		return nil
	})
	return nil
}

func (p port) start(cleanup *sysutil.Cleanup) error {
	switch p.Protocol {
	case "tcp":
		listener, err := p.listenTCP()
		if err != nil {
			return err
		}
		proxy := relay.Proxy{Listener: listener, Dial: p.dialTCP, Answers: p.answers, Log: slog.With("port", p.LocalForward)}
		relay.Serve(listener, proxy.Serve, cleanup)
	case "udp":
		conn, err := p.listenUDP()
		if err != nil {
			return err
		}
		relay.Serve(conn, func(ctx context.Context) { p.serveUDP(ctx, conn) }, cleanup)
	default:
		return fmt.Errorf("the protocol %q is not supported", p.Protocol)
	}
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
