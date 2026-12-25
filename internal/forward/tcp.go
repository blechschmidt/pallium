package forward

import (
	"context"
	"net"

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

func (p port) dialTCP(ctx context.Context) (*net.TCPConn, error) {
	conn, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}
