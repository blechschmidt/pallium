package netstack

import (
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/blechschmidt/pallium/internal/relay"
)

// flows passes on datagrams and echo requests.
type flows struct {
	*netStack
	sockets *relay.Flows[flow, *net.UDPConn]
	// associations replaces the sockets if there is a proxy.
	associations *relay.Flows[flow, *association]
}

// flow identifies a socket of a program, which gets one of the host. The program can use it for any number of
// destinations.
type flow struct {
	protocol tcpip.TransportProtocolNumber
	// program is the address of the socket. For echo requests, all ports are their identifier.
	program netip.AddrPort
}

func newFlows(s *netStack) *flows {
	return &flows{
		netStack: s, sockets: relay.NewFlows[flow, *net.UDPConn](1),
		associations: relay.NewFlows[flow, *association](associationFiles),
	}
}

// handleUDP processes a datagram of a program.
func (f *flows) handleUDP(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	datagram := header.UDP(pkt.TransportHeader().Slice())
	// The checksum of a datagram with a wrong length is never valid.
	_, valid := header.UDPValid(datagram, pkt.Data().Checksum, uint16(pkt.Data().Size()), pkt.NetworkProtocolNumber,
		id.Remote.Addr(), id.Local.Addr(), pkt.RXChecksumValidated)
	if valid {
		data := pkt.Data().AsRange().ToSlice()[:datagram.Length()-header.UDPMinimumSize]
		f.forward(flow{header.UDPProtocolNumber, id.Remote}, id.Local, pkt, data)
	}
	return true
}

// handleEcho processes an echo request of a program. If the result is false, the stack answers it itself.
func (f *flows) handleEcho(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if f.config.isOwn(id.Local.Addr()) {
		return false
	}
	message := slices.Concat(pkt.TransportHeader().Slice(), pkt.Data().AsRange().ToSlice())
	if isEchoRequest(pkt.TransportProtocolNumber, message) {
		program := netip.AddrPortFrom(id.Remote.Addr(), id.Local.Port())
		f.forward(flow{pkt.TransportProtocolNumber, program}, id.Local, pkt, message)
	}
	return true
}

// forward sends the data of a packet to its destination. If that fails, the program gets to know the reason.
func (f *flows) forward(from flow, to netip.AddrPort, pkt *stack.PacketBuffer, data []byte) {
	destination, reason := f.config.destination(to)
	if reason == accepted {
		err := f.send(from, destination, data)
		if err != nil {
			slog.Debug("cannot send a packet", "destination", destination, "error", err)
		}
		reason = rejectionOf(err)
	}
	f.reject(pkt, reason)
}

// send sends data to a destination. If this is not possible without waiting, the data is lost.
func (f *flows) send(from flow, to netip.AddrPort, data []byte) error {
	if f.config.Proxy != nil {
		return f.sendToProxy(from, to, data)
	}
	open := func() (*net.UDPConn, error) { return f.config.listenUDP(to.Addr()) }
	if from.protocol != header.UDPProtocolNumber {
		open = func() (*net.UDPConn, error) { return f.config.listenEcho(to.Addr()) }
	}
	socket, err := f.sockets.Get(from, open, func(socket *relay.Flow[*net.UDPConn]) error { return f.receive(from, socket) })
	if err != nil {
		return err
	}
	return socket.Send(data, to.Port(), relay.Sockaddr(to))
}

// receive waits for an answer or an error, and passes it on to the program.
func (f *flows) receive(to flow, socket *relay.Flow[*net.UDPConn]) error {
	return relay.Receive(socket.Conn, func(fd int, buffer []byte) bool {
		size, sender, err := unix.Recvfrom(fd, buffer, unix.MSG_DONTWAIT)
		if err != nil {
			// The kernel reports the error of an earlier packet in the same way as one of this call.
			return f.receiveError(to, fd) || err != unix.EAGAIN
		}
		f.answer(to, sender, buffer[:size], socket)
		return true
	})
}

// answer passes a packet on to the program.
func (f *flows) answer(to flow, sender unix.Sockaddr, data []byte, socket *relay.Flow[*net.UDPConn]) {
	from := f.addressOf(sender, to)
	if !from.IsValid() || to.protocol != header.UDPProtocolNumber && !isEchoReply(to.protocol, data) {
		return
	}
	socket.Continue()
	f.deliver(from, to, data)
}

// deliver sends data to the program of a flow.
func (f *flows) deliver(from netip.AddrPort, to flow, data []byte) {
	pkt := newPacket(to.protocol, from, to.program, data)
	defer pkt.DecRef()
	if err := f.write(from.Addr(), to.program.Addr(), pkt); err != nil {
		slog.Debug("cannot pass a packet on to a program", "source", from, "error", err)
	}
}

// receiveError takes an error from the queue of a socket and passes it on to the program. If the result is false, the
// queue is empty.
func (f *flows) receiveError(to flow, fd int) bool {
	var control [128]byte
	var data [header.ICMPv4MinimumSize]byte // the beginning of an echo request, or of the data in a datagram
	size, controlSize, _, destination, err := unix.Recvmsg(fd, data[:], control[:], unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
	if err != nil {
		return false
	}
	from := f.addressOf(destination, to)
	if !from.IsValid() || to.protocol != header.UDPProtocolNumber && size < len(data) {
		return true
	}
	f.rejectData(to, from, data[:size], rejectionOf(queuedError(control[:controlSize])))
	return true
}

// rejectData tells a program why data that it has sent earlier does not reach the destination. Only the beginning of the
// data is necessary.
func (f *flows) rejectData(from flow, to netip.AddrPort, data []byte, reason rejection) {
	pkt := newPacket(from.protocol, from.program, to, data)
	defer pkt.DecRef()
	addNetworkHeader(pkt, from.program.Addr(), to.Addr())
	f.reject(pkt, reason)
}

// addressOf returns the address under which the program of a flow knows the other side. It is invalid if the program must
// not exchange packets with it.
func (f *flows) addressOf(address unix.Sockaddr, of flow) netip.AddrPort {
	other := f.config.source(fromSockaddr(address))
	if of.protocol != header.UDPProtocolNumber && other.IsValid() {
		return netip.AddrPortFrom(other.Addr(), of.program.Port())
	}
	return other
}

// queuedError returns the error in the control data of a message from the error queue.
func queuedError(control []byte) error {
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return nil
	}
	for _, message := range messages {
		isError := message.Header.Level == unix.IPPROTO_IP && message.Header.Type == unix.IP_RECVERR ||
			message.Header.Level == unix.IPPROTO_IPV6 && message.Header.Type == unix.IPV6_RECVERR
		if !isError {
			continue
		}
		var details unix.SockExtendedErr
		if _, err := binary.Decode(message.Data, binary.NativeEndian, &details); err == nil {
			return unix.Errno(details.Errno)
		}
	}
	return nil
}
