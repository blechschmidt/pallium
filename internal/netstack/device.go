package netstack

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// device connects a stack with a TUN device. The package fdbased of gVisor has the same purpose, but it discards packets
// with less than four bytes after the header of the Internet Protocol. The last fragment of a packet can be that short.
type device struct {
	// Endpoint contains the properties of the device. Its queue remains empty.
	*channel.Endpoint
	file syscall.RawConn
}

// newDevice returns the link for a device. The caller keeps the file open.
func newDevice(file *os.File, mtu uint32) (*device, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &device{Endpoint: channel.New(0, mtu, ""), file: raw}, nil
}

// WritePackets implements [stack.LinkWriter].
func (d *device) WritePackets(packets stack.PacketBufferList) (int, tcpip.Error) {
	for i, pkt := range packets.AsSlice() {
		var writeErr error
		err := d.file.Write(func(fd uintptr) bool {
			_, writeErr = retry(func() (int, error) { return unix.Writev(int(fd), pkt.AsSlices()) })
			return writeErr != unix.EAGAIN
		})
		if errno, ok := writeErr.(unix.Errno); ok {
			return i, tcpip.TranslateErrno(errno)
		}
		if err != nil { // The file is closed.
			return i, &tcpip.ErrClosedForSend{}
		}
	}
	return packets.Len(), nil
}

// receive passes all packets of the device on to the stack, until the device does not exist any more. It returns the
// reason.
func (d *device) receive() error {
	packet := make([]byte, d.MTU())
	for {
		var size int
		var readErr error
		err := d.file.Read(func(fd uintptr) bool {
			size, readErr = retry(func() (int, error) { return unix.Read(int(fd), packet) })
			return readErr != unix.EAGAIN
		})
		if err := errors.Join(err, readErr); err != nil {
			return err
		}
		if size == 0 {
			return errors.New("the device has been closed")
		}
		d.deliver(packet[:size])
	}
}

// deliver passes a packet on to the stack.
func (d *device) deliver(packet []byte) {
	var protocol tcpip.NetworkProtocolNumber
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		protocol = header.IPv4ProtocolNumber
	case header.IPv6Version:
		protocol = header.IPv6ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	defer pkt.DecRef()
	d.InjectInbound(protocol, pkt)
}
