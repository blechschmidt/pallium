package relay

import (
	"errors"
	"net/netip"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Send sends a packet. The address is not valid if the socket has a connection. If it is not possible to send without
// waiting, the packet is lost.
//
// This happens if there are too many packets for machines that do not answer. The kernel looks for each of them for a few
// seconds, and until then, their packets occupy the buffer of the socket. Nobody else would get an answer in this time.
func Send(conn syscall.Conn, data []byte, to netip.AddrPort) error {
	return SendWith(conn, data, nil, to)
}

// SendWith is like [Send], but the packet has control messages, for example with the address of the sender.
func SendWith(conn syscall.Conn, data, control []byte, to netip.AddrPort) error {
	return send(conn, data, control, Sockaddr(to))
}

// send does the same for an address that is nil if the socket has a connection.
func send(conn syscall.Conn, data, control []byte, to unix.Sockaddr) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		// The kernel reports the error of an earlier packet in the next call, whatever its destination is.
		for range 2 {
			if _, sendErr = unix.SendmsgN(int(fd), data, control, to, unix.MSG_DONTWAIT); sendErr == nil {
				break
			}
		}
		return true
	})
	return errors.Join(err, sendErr)
}

// Sockaddr converts an address for a system call. If its zone is not a number, the socket has to determine the interface.
// The result is nil if the address is not valid.
func Sockaddr(address netip.AddrPort) unix.Sockaddr {
	if !address.IsValid() {
		return nil
	}
	port := int(address.Port())
	if address.Addr().Is4() {
		return &unix.SockaddrInet4{Port: port, Addr: address.Addr().As4()}
	}
	zone, _ := strconv.ParseUint(address.Addr().Zone(), 10, 32)
	return &unix.SockaddrInet6{Port: port, Addr: address.Addr().As16(), ZoneId: uint32(zone)}
}
