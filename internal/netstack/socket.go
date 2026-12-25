package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// control sets the options of a socket of the host before it is used. The network is "tcp4", for example.
func (c Config) control(network, _ string, socket syscall.RawConn) error {
	var optionErr error
	err := socket.Control(func(fd uintptr) { optionErr = c.setOptions(int(fd), network) })
	return errors.Join(err, optionErr)
}

func (c Config) setOptions(fd int, network string) error {
	if c.Interface != "" {
		if err := unix.BindToDevice(fd, c.Interface); err != nil {
			return fmt.Errorf("cannot use the network interface %s: %w", c.Interface, err)
		}
	}
	if c.Mark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(c.Mark)); err != nil {
			return fmt.Errorf("cannot mark the traffic: %w", err)
		}
	}
	if strings.HasPrefix(network, "tcp") {
		return nil
	}
	// Go permits broadcasts by default. A router would not forward them.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BROADCAST, 0); err != nil {
		return err
	}
	// The socket keeps errors such as that nobody listens at a port, together with the affected destination.
	if strings.HasSuffix(network, "4") {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1)
}

// listenUDP returns a socket that can exchange datagrams with any address of the same IP version as the given one.
func (c Config) listenUDP(address netip.Addr) (*net.UDPConn, error) {
	listener := net.ListenConfig{Control: c.control}
	conn, err := listener.ListenPacket(context.Background(), networkOf("udp", address), "")
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// listenEcho returns a socket that can send echo requests to any address of the same IP version as the given one, and
// gets the answers. In contrast to a raw socket, it does not require any privileges, but the host can forbid it.
func (c Config) listenEcho(address netip.Addr) (*net.UDPConn, error) {
	family, protocol := unix.AF_INET, unix.IPPROTO_ICMP
	if address.Is6() {
		family, protocol = unix.AF_INET6, unix.IPPROTO_ICMPV6
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	file := os.NewFile(uintptr(fd), "echo socket")
	defer file.Close()
	if err := c.setOptions(fd, networkOf("ping", address)); err != nil {
		return nil, err
	}
	conn, err := net.FilePacketConn(file) // It duplicates the file.
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// networkOf returns the name of a protocol for the IP version of an address, such as udp4.
func networkOf(protocol string, address netip.Addr) string {
	if address.Is4() {
		return protocol + "4"
	}
	return protocol + "6"
}

// toSockaddr converts an address for a system call.
func toSockaddr(address netip.AddrPort) unix.Sockaddr {
	port := int(address.Port())
	if address.Addr().Is4() {
		return &unix.SockaddrInet4{Port: port, Addr: address.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: port, Addr: address.Addr().As16(), ZoneId: zoneID(address.Addr().Zone())}
}

// fromSockaddr converts the address of a peer. The zone of the result is missing.
func fromSockaddr(address unix.Sockaddr) netip.AddrPort {
	switch address := address.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(address.Addr), uint16(address.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(address.Addr), uint16(address.Port))
	}
	return netip.AddrPort{}
}

// zoneID returns the number of a zone, which must be numeric.
func zoneID(zone string) uint32 {
	index, _ := strconv.ParseUint(zone, 10, 32)
	return uint32(index)
}
