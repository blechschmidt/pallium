package forward

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/relay"
)

const maxDatagram = 64 << 10

// client identifies a socket that sends datagrams to a port of the host. The server in the session sees another socket
// for each of them.
type client struct {
	address netip.AddrPort
	// server is the address of the host that the client uses. The answers have to come from there.
	server [4]byte
}

func (p port) listenUDP() (*net.UDPConn, error) {
	config := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var optionErr error
		err := conn.Control(func(fd uintptr) {
			optionErr = os.NewSyscallError("setsockopt", unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1))
		})
		return errors.Join(err, optionErr)
	}}
	conn, err := config.ListenPacket(context.Background(), "udp4", p.Host.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// serveUDP passes on datagrams until the context is cancelled.
func (p port) serveUDP(ctx context.Context, conn *net.UDPConn) {
	flows := relay.NewFlows[client, *net.UDPConn](1)
	defer flows.Close()
	data, control := make([]byte, maxDatagram), make([]byte, 128)
	for {
		size, controlSize, _, address, err := conn.ReadMsgUDPAddrPort(data, control)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("cannot receive a datagram", "port", p.LocalForward, "error", err)
			relay.Pause(ctx)
			continue
		}
		from := client{address, destination(control[:controlSize])}
		if err := p.send(ctx, flows, from, conn, data[:size]); err != nil {
			slog.Debug("cannot pass on a datagram", "port", p.LocalForward, "client", address, "error", err)
		}
	}
}

// send passes a datagram of a client on to the server. The answers of the server use the given socket.
func (p port) send(ctx context.Context, flows *relay.Flows[client, *net.UDPConn], from client, conn *net.UDPConn, data []byte) error {
	open := func() (*net.UDPConn, error) {
		server, err := p.dial(ctx)
		if err != nil {
			return nil, err
		}
		return server.(*net.UDPConn), nil
	}
	flow, err := flows.Get(from, open, func(flow *relay.Flow[*net.UDPConn]) error { return answer(flow, from, conn) })
	if err != nil {
		return err
	}
	return flow.Send(data, p.Guest.Port(), nil)
}

// answer waits for a datagram of the server and passes it on to the client.
func answer(flow *relay.Flow[*net.UDPConn], to client, conn *net.UDPConn) error {
	var readErr error
	err := relay.Receive(flow.Conn, func(fd int, buffer []byte) bool {
		size, err := unix.Read(fd, buffer)
		switch err {
		case nil:
		case unix.EAGAIN:
			return false
		case unix.ECONNREFUSED, unix.EHOSTUNREACH, unix.ENETUNREACH:
			return true // The server can start later. For it, the client remains the same.
		default:
			readErr = err
			return true
		}
		flow.Continue()
		control := unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: to.server})
		if err := relay.SendWith(conn, buffer[:size], control, to.address); err != nil {
			slog.Debug("cannot pass on an answer", "client", to.address, "error", err)
		}
		return true
	})
	return errors.Join(err, readErr)
}

// destination returns the address of the host to which a datagram was sent.
func destination(control []byte) [4]byte {
	messages, _ := unix.ParseSocketControlMessage(control)
	for _, message := range messages {
		var info unix.Inet4Pktinfo
		if message.Header.Level == unix.IPPROTO_IP && message.Header.Type == unix.IP_PKTINFO {
			if _, err := binary.Decode(message.Data, binary.NativeEndian, &info); err == nil {
				return info.Spec_dst
			}
		}
	}
	return [4]byte{} // The kernel chooses the address.
}
