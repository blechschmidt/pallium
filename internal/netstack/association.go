package netstack

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/blechschmidt/pallium/internal/proxy"
	"github.com/blechschmidt/pallium/internal/relay"
)

const (
	// associationFiles is the number of files that an association needs.
	associationFiles = 2
	// maxWaiting limits the memory for the datagrams of an association that wait for the proxy. Each of them needs some in
	// addition to its data.
	maxWaiting       = 64 << 10
	datagramOverhead = 64
	// quoteLength is the length of the data in an error message for a program.
	quoteLength = 8
	// associationPatience is the time after which a datagram from a program that has ended is not worth waiting for the proxy
	// any longer.
	associationPatience = 3 * time.Second
	// settlingTime is what a proxy needs to pass on a datagram. It does not do so after the end of the association.
	settlingTime = 100 * time.Millisecond
)

// association is the socket for the datagrams of a program that pass through a SOCKS proxy. The proxy receives them at an
// address that it announces, as long as another connection to it exists.
type association struct {
	*net.UDPConn
	end        context.CancelFunc
	deliveries *deliveries

	mu sync.Mutex
	// relay is the address at which the proxy receives the datagrams. It is not valid until the proxy has announced it.
	relay netip.AddrPort
	// err is the reason why the association does not work.
	err         error
	waiting     []datagram
	waitingSize int
}

// datagram is a message that a program has sent to a server.
type datagram struct {
	to   netip.AddrPort
	data []byte
}

// sendToProxy sends a datagram to a destination through the proxy. It keeps the data, so nobody must change it.
func (f *flows) sendToProxy(from flow, to netip.AddrPort, data []byte) error {
	if from.protocol != header.UDPProtocolNumber {
		return unix.EACCES // No proxy supports echo requests.
	}
	flow, err := f.associations.Get(from, func() (*association, error) { return f.associate(from) },
		func(flow *relay.Flow[*association]) error { return f.receiveFromProxy(from, flow) })
	if err != nil {
		return err
	}
	flow.Use(to.Port())
	err = flow.Conn.send(datagram{to, data})
	if err != nil && to.Port() == dnsPort { // The association has failed before, so this query was not among those that wait.
		f.problems.note(err)
	}
	return err
}

// associate starts to establish an association for the socket of a program. The datagrams wait for this.
func (f *flows) associate(from flow) (*association, error) {
	listener := net.ListenConfig{Control: controlWith(f.config.route)}
	conn, err := listener.ListenPacket(context.Background(), networkOf("udp", f.config.Proxy.Address.Addr()), "")
	if err != nil {
		return nil, err
	}
	ctx, end := context.WithCancel(context.Background())
	a := &association{UDPConn: conn.(*net.UDPConn), end: end, deliveries: &f.deliveries}
	f.deliveries.begin()
	go func() {
		defer a.Close()
		control, err := f.establish(ctx, a)
		f.deliveries.end()
		if err != nil {
			if ctx.Err() == nil { // Otherwise, nobody needs the association any more.
				f.rejectWaiting(from, a, err)
			}
			return
		}
		f.problems.solve(true)
		defer control.Close()
		defer context.AfterFunc(ctx, func() { control.Close() })()
		io.Copy(io.Discard, control) // The proxy does not send anything any more.
	}()
	return a, nil
}

// establish asks the proxy for an association and sends the waiting datagrams. The association exists as long as the
// resulting connection.
func (f *flows) establish(ctx context.Context, a *association) (*net.TCPConn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	dialer := f.config.dialer()
	control, address, err := f.config.Proxy.Associate(ctx, &dialer)
	if err != nil {
		return nil, err
	}
	if err := a.connect(address); err != nil {
		// The proxy has announced an address that cannot be reached. Usually, it is another one of the same computer.
		slog.Debug("cannot use the address of the proxy for datagrams", "address", address, "error", err)
		if err := a.connect(netip.AddrPortFrom(f.config.Proxy.Address.Addr(), address.Port())); err != nil {
			control.Close()
			return nil, err
		}
	}
	return control, nil
}

// rejectWaiting tells the program why its datagrams do not reach their destinations.
func (f *flows) rejectWaiting(from flow, a *association, err error) {
	reason := rejectionOf(err)
	isQuery := false
	for _, datagram := range a.fail(err) {
		isQuery = isQuery || datagram.to.Port() == dnsPort
		f.rejectData(from, datagram.to, datagram.data[:min(len(datagram.data), quoteLength)], reason)
	}
	slog.Debug("cannot send datagrams through the proxy", "error", err)
	if details, ok := errors.AsType[*proxy.Error](err); !ok || !details.NoUDP || isQuery {
		f.problems.note(err)
	}
}

// receiveFromProxy waits for a datagram and passes it on to the program.
func (f *flows) receiveFromProxy(to flow, socket *relay.Flow[*association]) error {
	return relay.Receive(socket.Conn, func(fd int, buffer []byte) bool {
		size, sender, err := unix.Recvfrom(fd, buffer, unix.MSG_DONTWAIT)
		if err != nil {
			return err != unix.EAGAIN
		}
		from, data := proxy.ParseDatagram(buffer[:size])
		from = f.config.source(from)
		sameVersion := from.Addr().Is4() == to.program.Addr().Is4()
		if from.IsValid() && sameVersion && socket.Conn.isRelay(fromSockaddr(sender)) {
			socket.Continue()
			f.deliver(from, to, data)
		}
		return true
	})
}

// Close implements [relay.Socket]. It also tells the proxy that the association is not necessary any more.
func (a *association) Close() error {
	a.end()
	return a.UDPConn.Close()
}

// connect uses the given address of the proxy from now on, and sends the waiting datagrams to it.
func (a *association) connect(address netip.AddrPort) error {
	socket, err := a.SyscallConn()
	if err != nil {
		return err
	}
	var connectErr error
	err = socket.Control(func(fd uintptr) { connectErr = unix.Connect(int(fd), relay.Sockaddr(address)) })
	if err := errors.Join(err, connectErr); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.relay = address
	for _, datagram := range a.waiting {
		if err := a.write(datagram); err != nil {
			slog.Debug("cannot send a datagram to the proxy", "destination", datagram.to, "error", err)
		}
	}
	a.waiting = nil
	return nil
}

// isRelay says whether the proxy uses an address for datagrams.
func (a *association) isRelay(address netip.AddrPort) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return address == a.relay
}

// send sends a datagram as soon as the association exists. If too many of them wait for this, it is lost.
func (a *association) send(d datagram) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.err != nil:
		return a.err
	case a.relay.IsValid():
		return a.write(d)
	}
	if size := a.waitingSize + len(d.data) + datagramOverhead; size <= maxWaiting {
		a.waiting, a.waitingSize = append(a.waiting, d), size
		a.deliveries.note()
	}
	return nil
}

// write sends a datagram to the proxy.
func (a *association) write(d datagram) error {
	buffer := relay.TakeBuffer()
	defer relay.ReturnBuffer(buffer)
	a.deliveries.note()
	return relay.Send(a, proxy.AppendDatagram(buffer[:0], d.to, d.data), netip.AddrPort{})
}

// fail makes further calls of send return an error, and returns the datagrams that still wait.
func (a *association) fail(err error) []datagram {
	a.mu.Lock()
	defer a.mu.Unlock()
	waiting := a.waiting
	a.err, a.waiting = err, nil
	return waiting
}

// deliveries says whether the proxy can still have datagrams that it has not passed on yet. The zero value is ready to use.
type deliveries struct {
	mu sync.Mutex
	// pending is the number of associations that do not exist yet.
	pending int
	// last is the time at which the last datagram has begun to wait for its association, or has been sent to the proxy.
	last time.Time
}

// begin notes that datagrams have to wait for an association from now on.
func (d *deliveries) begin() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending++
}

// end notes that an association exists, or that there is not going to be one.
func (d *deliveries) end() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending--
}

// note processes a further datagram.
func (d *deliveries) note() {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.last = now
}

// complete says whether there is no reason to keep the associations any longer if the programs have ended.
func (d *deliveries) complete() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	passed := time.Since(d.last)
	return d.pending == 0 && passed >= settlingTime || passed >= associationPatience
}
