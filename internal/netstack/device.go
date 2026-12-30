package netstack

import (
	"errors"
	"os"
	"slices"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// maxParts is the largest number of parts in which the kernel accepts a packet (IOV_MAX).
const maxParts = 1024

// device connects a stack with a TUN device. The package fdbased of gVisor has the same purpose, but it discards packets
// with less than four bytes after the header of the Internet Protocol. The last fragment of a packet can be that short.
type device struct {
	// Endpoint contains the properties of the device. Its queue remains empty.
	*channel.Endpoint
	file syscall.RawConn

	delivering sync.Mutex // held while the stack processes packets
	removed    bool       // whether the device does not exist any more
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
		parts := pkt.AsSlices()
		if len(parts) > maxParts { // The packet contains many small messages.
			parts = [][]byte{slices.Concat(parts...)}
		}
		var writeErr error
		err := d.file.Write(func(fd uintptr) bool {
			_, writeErr = sysutil.Retry(func() (int, error) { return unix.Writev(int(fd), parts) })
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
	var readErr error
	err := d.file.Read(func(fd uintptr) bool {
		d.delivering.Lock()
		defer d.delivering.Unlock()
		for {
			var size int
			size, readErr = sysutil.Retry(func() (int, error) { return unix.Read(int(fd), packet) })
			switch {
			case readErr != nil:
				return readErr != unix.EAGAIN
			case size == 0:
				readErr = errors.New("the device has been closed")
				return true
			}
			d.deliver(packet[:size])
		}
	})
	d.delivering.Lock()
	defer d.delivering.Unlock()
	d.removed = true
	return errors.Join(err, readErr)
}

// idle says whether the stack has processed all packets of the device so far.
func (d *device) idle() bool {
	d.delivering.Lock()
	defer d.delivering.Unlock()
	idle := d.removed
	d.file.Control(func(fd uintptr) {
		files := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err := sysutil.Retry(func() (int, error) { return unix.Poll(files, 0) })
		idle = idle || err == nil && files[0].Revents&unix.POLLIN == 0
	})
	return idle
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
