package dhcp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/relay"
)

// The times of RFC 4861 for router advertisements that nobody has asked for.
const (
	minInterval = 200 * time.Second
	maxInterval = 600 * time.Second
	// The first few ones follow each other faster, because some may get lost.
	initialInterval = 16 * time.Second
	initialCount    = 3
	// pauseTime is the shortest time between two of them.
	pauseTime = 3 * time.Second
	// waitInterval is the time after which the server looks again for its link-local address.
	waitInterval = 50 * time.Millisecond
)

// The times for which the information in a router advertisement is valid. If a session ends unexpectedly, the machines
// have to notice it. The latter two are those that RFC 9096 recommends.
const (
	routerLifetime    = 3 * maxInterval
	preferredLifetime = 45 * time.Minute
	validLifetime     = 90 * time.Minute
)

// The optional fields of a router advertisement, whose lengths are multiples of 8 bytes. See RFC 4861 and RFC 8106.
const (
	fieldHardwareAddress = 1
	fieldPrefix          = 3
	fieldMTU             = 5
	fieldDNS             = 25

	fieldUnit = 8
)

const (
	hopLimit = 64 // of the packets that the machines send
	// ownHopLimit is the hop limit of the messages between neighbors. A router reduces it, so nobody else can send them.
	ownHopLimit = 255
	// otherInformation is a flag that says that further information is available over DHCPv6.
	otherInformation = 0x40
	// onLink and autonomous are flags of a prefix. They say that the machines reach each other directly, and choose their
	// addresses themselves.
	onLink, autonomous = 0x80, 0x40

	solicitationLength = 8
)

var allNodes = netip.MustParseAddr("ff02::1")

var errNoLinkLocal = errors.New("the bridge has no link-local address yet")

// routerConn is the socket of a router. It is implemented by [ipv6.PacketConn].
type routerConn interface {
	ReadFrom(message []byte) (size int, control *ipv6.ControlMessage, from net.Addr, err error)
	WriteBatch(messages []ipv6.Message, flags int) (count int, err error)
}

// router announces itself as the gateway for IPv6. The machines choose their addresses themselves.
type router struct {
	link *network.Interface
	// linkLocal returns the address of the router. As long as there is none, the result is invalid.
	linkLocal func() (netip.Addr, error)
	prefix    netip.Prefix
	dns       []netip.Addr
	conn      routerConn
	// solicited gets a value if a machine without an address has asked for an advertisement.
	solicited chan struct{}
}

func newRouter(link *network.Interface, conn net.PacketConn, prefix netip.Prefix, dns []netip.Addr) (*router, error) {
	socket := ipv6.NewPacketConn(conn)
	// The kernel receives the messages to all routers anyway, because forwarding is enabled.
	var filter ipv6.ICMPFilter
	filter.SetAll(true)
	filter.Accept(ipv6.ICMPTypeRouterSolicitation)
	if err := errors.Join(socket.SetICMPFilter(&filter), socket.SetControlMessage(ipv6.FlagHopLimit, true)); err != nil {
		return nil, fmt.Errorf("cannot announce a router: %w", err)
	}
	return &router{link, link.LinkLocal, prefix, dns, socket, make(chan struct{}, 1)}, nil
}

// serve answers the questions of the machines until the context is cancelled.
func (r *router) serve(ctx context.Context) {
	buffer := make([]byte, maxMessage)
	for {
		size, control, from, err := r.conn.ReadFrom(buffer)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("cannot receive router solicitations", "error", err)
			relay.Pause(ctx)
			continue
		}
		machine, _ := netip.AddrFromSlice(from.(*net.IPAddr).IP)
		if control == nil || !isSolicitation(buffer[:size], control.HopLimit) {
			continue
		}
		if machine.IsLinkLocalUnicast() && r.send(machine, false) == nil {
			continue
		}
		select {
		case r.solicited <- struct{}{}:
		default:
		}
	}
}

// isSolicitation says whether a message is a valid router solicitation.
func isSolicitation(message []byte, limit int) bool {
	if limit != ownHopLimit || len(message) < solicitationLength ||
		message[0] != byte(ipv6.ICMPTypeRouterSolicitation) || message[1] != 0 {
		return false
	}
	for fields := message[solicitationLength:]; len(fields) > 0; {
		if len(fields) < fieldUnit || fields[1] == 0 || len(fields) < fieldUnit*int(fields[1]) {
			return false
		}
		fields = fields[fieldUnit*int(fields[1]):]
	}
	return true
}

// advertise sends advertisements to all machines until the context is cancelled. The last one tells them that there is
// no router any more.
func (r *router) advertise(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	var last time.Time
	for count := 0; ; {
		select {
		case <-timer.C:
			err := r.send(allNodes, false)
			if errors.Is(err, errNoLinkLocal) {
				timer.Reset(waitInterval)
				continue
			}
			if err != nil {
				slog.Debug("cannot announce a router", "error", err)
			}
			count++
			last = time.Now()
			timer.Reset(nextInterval(count))
		case <-r.solicited:
			timer.Reset(time.Until(last.Add(pauseTime)))
		case <-ctx.Done():
			if err := r.send(allNodes, true); err != nil {
				slog.Debug("cannot tell the machines at the bridge that it ends", "error", err)
			}
			return
		}
	}
}

// nextInterval returns the time between the last advertisement and the next one. The parameter is the number of those so
// far.
func nextInterval(count int) time.Duration {
	if count < initialCount {
		return initialInterval
	}
	return minInterval + rand.N(maxInterval-minInterval)
}

// send sends an advertisement to an address.
func (r *router) send(to netip.Addr, end bool) error {
	from, err := r.linkLocal()
	if err != nil {
		return err
	}
	if !from.IsValid() {
		return errNoLinkLocal
	}
	control := &ipv6.ControlMessage{HopLimit: ownHopLimit, Src: from.AsSlice(), IfIndex: r.link.Index}
	_, err = r.conn.WriteBatch([]ipv6.Message{{
		Buffers: [][]byte{r.advertisement(end)}, OOB: control.Marshal(), Addr: &net.IPAddr{IP: to.AsSlice()},
	}}, unix.MSG_DONTWAIT) // It must not wait, see relay.Send.
	return err
}

// advertisement returns a router advertisement. The last one of a session says that all information is invalid.
func (r *router) advertisement(end bool) []byte {
	seconds := func(lifetime time.Duration) uint32 {
		if end {
			return 0
		}
		return uint32(lifetime / time.Second)
	}
	// The kernel computes the checksum. The last two values would be times for the detection of unreachable machines.
	m := []byte{byte(ipv6.ICMPTypeRouterAdvertisement), 0, 0, 0, hopLimit, otherInformation}
	m = binary.BigEndian.AppendUint16(m, uint16(seconds(routerLifetime)))
	m = append(m, make([]byte, 8)...)

	m = append(m, fieldHardwareAddress, 1)
	m = append(m, r.link.HardwareAddr...)

	m = append(m, fieldMTU, 1, 0, 0)
	m = binary.BigEndian.AppendUint32(m, uint32(r.link.MTU))

	m = append(m, fieldPrefix, 4, byte(r.prefix.Bits()), onLink|autonomous)
	m = binary.BigEndian.AppendUint32(m, seconds(validLifetime))
	m = binary.BigEndian.AppendUint32(m, seconds(preferredLifetime))
	m = append(m, 0, 0, 0, 0)
	m = append(m, r.prefix.Masked().Addr().AsSlice()...)

	if len(r.dns) > 0 {
		m = append(m, fieldDNS, byte(1+2*len(r.dns)), 0, 0)
		m = binary.BigEndian.AppendUint32(m, seconds(routerLifetime))
		for _, server := range r.dns {
			m = append(m, server.AsSlice()...)
		}
	}
	return m
}
