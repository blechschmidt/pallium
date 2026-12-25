package network

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ListenPacket returns a socket for packets that arrive at this end of a link. Its own packets leave there as well. The
// parameters are those of [net.ListenPacket], but the address must not contain a name.
func (e End) ListenPacket(protocol, address string) (conn net.PacketConn, err error) {
	err = e.Space.Do(func() error {
		conn, err = e.listenConfig().ListenPacket(context.Background(), protocol, address)
		return err
	})
	return conn, err
}

// ListenTCP returns a socket for connections that arrive at this end of a link.
func (e End) ListenTCP(address netip.AddrPort) (*net.TCPListener, error) {
	var listener net.Listener
	err := e.Space.Do(func() (err error) {
		listener, err = e.listenConfig().Listen(context.Background(), "tcp", address.String())
		return err
	})
	if err != nil {
		return nil, err
	}
	return listener.(*net.TCPListener), nil
}

func (e End) listenConfig() *net.ListenConfig {
	config := &net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var optionErr error
		err := conn.Control(func(fd uintptr) {
			optionErr = os.NewSyscallError("setsockopt", unix.BindToDevice(int(fd), e.Name))
		})
		return errors.Join(err, optionErr)
	}}
	config.SetMultipathTCP(false) // There is only one path.
	return config
}
