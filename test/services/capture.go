package services

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// captureBuffer is the size of the packets that the kernel stores until the program reads them.
	captureBuffer = 64 << 20
	// captureLength is how much of each packet is saved. Virtual network interfaces also transport packets that are far
	// larger than usual, and nobody needs their whole content.
	captureLength = 2048
	// maximumFrame is larger than any packet.
	maximumFrame = 1 << 17
	// captureDelay is the time that packets may take from the client to the capture if the computer is busy.
	captureDelay = 100 * time.Millisecond
)

// A Capture records all packets that a machine exchanges with others, usually those of the client. It takes place at the
// provider's end of the lines, so it shows what really leaves the client, whatever pallium does with namespaces, routes and
// firewall rules.
type Capture struct {
	path    string
	output  *os.File
	links   []*captureLink
	running sync.WaitGroup
	stop    func() error

	mu      sync.Mutex // protects the following fields
	writer  *pcapWriter
	packets []Packet
}

// captureLink is a line that a capture observes.
type captureLink struct {
	name   string // of the network interface of the client
	socket *os.File
	err    error
}

// Capture starts to record the packets of the client. If the test fails, the recording is saved with its artifacts as a
// file for tcpdump or Wireshark.
func (l *Lab) Capture(t testing.TB) *Capture {
	t.Helper()
	links := map[string]string{"eth0": l.Client.Name}
	if l.PPPoE != nil {
		links[pppoeInterface] = dslName(l.Client)
	}
	return l.capture(t, l.Client.Name, links)
}

// CaptureServer starts to record the packets of the server that provides a service. This shows how others use it.
func (l *Lab) CaptureServer(t testing.TB, service Service) *Capture {
	t.Helper()
	return l.capture(t, string(service), map[string]string{"eth0": string(service)})
}

// capture starts to record the packets of a machine.
func (l *Lab) capture(t testing.TB, machine string, links map[string]string) *Capture {
	t.Helper()
	directory, keep := artifactDirectory(t)
	if !keep {
		directory = t.TempDir()
	} else if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := newCapture(l.router, links, directory, machine)
	if err != nil {
		t.Fatalf("cannot record the packets of the machine %s: %v", machine, err)
	}
	t.Cleanup(func() {
		c.stop()
		if !t.Failed() {
			os.Remove(c.path)
		}
	})
	return c
}

// newCapture starts to record packets on network interfaces of the router. The keys of the map are the names of the
// interfaces at the other end, which belong to the given machine.
func newCapture(router *Machine, links map[string]string, directory, machine string) (_ *Capture, err error) {
	output, err := os.CreateTemp(directory, machine+"-*.pcap")
	if err != nil {
		return nil, err
	}
	c := &Capture{path: output.Name(), output: output, writer: newPcapWriter(output)}
	c.stop = sync.OnceValue(c.end)
	defer func() {
		if err != nil {
			c.stop()
			os.Remove(c.path)
		}
	}()
	if err := output.Chmod(0o644); err != nil {
		return nil, err
	}
	for name, routerInterface := range links {
		link := &captureLink{name: name}
		err := router.Do(func() (err error) {
			link.socket, err = openPacketSocket(routerInterface)
			return err
		})
		if err != nil {
			return nil, err
		}
		c.links = append(c.links, link)
		c.running.Go(func() { link.err = c.record(link) })
	}
	return c, nil
}

// openPacketSocket opens a socket that receives all packets of an interface in the current network namespace.
func openPacketSocket(interfaceName string) (*os.File, error) {
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		return nil, err
	}
	// With the protocol 0, the socket receives nothing until it is bound to the interface.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	const everything = unix.ETH_P_ALL<<8&0xff00 | unix.ETH_P_ALL>>8 // in the byte order of the network
	err = errors.Join(
		os.NewSyscallError("setsockopt", unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, captureBuffer)),
		os.NewSyscallError("bind", unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: everything, Ifindex: link.Attrs().Index})),
	)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "packets of "+interfaceName), nil
}

// record saves the packets of a line until the deadline of the socket expires.
func (c *Capture) record(link *captureLink) error {
	conn, err := link.socket.SyscallConn()
	if err != nil {
		return err
	}
	buffer := make([]byte, maximumFrame)
	var failure error
	// drain reads all packets that have arrived. It returns whether the recording has to end.
	drain := func(fd uintptr) bool {
		for failure == nil {
			n, from, err := unix.Recvfrom(int(fd), buffer, 0)
			if err == unix.EAGAIN {
				return false
			}
			if err != nil {
				failure = os.NewSyscallError("recvfrom", err)
				break
			}
			source, ok := from.(*unix.SockaddrLinklayer)
			packet := decodeFrame(buffer[:n])
			packet.Time, packet.Interface = time.Now(), link.name
			// What arrives at the interface of the router has been sent by the client.
			packet.Sent = ok && source.Pkttype != unix.PACKET_OUTGOING
			failure = c.save(packet, buffer[:n])
		}
		return true
	}
	if err := conn.Read(drain); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	// Packets that have arrived in the meantime
	err = conn.Control(func(fd uintptr) {
		drain(fd)
		statistics, err := unix.GetsockoptTpacketStats(int(fd), unix.SOL_PACKET, unix.PACKET_STATISTICS)
		switch {
		case err != nil:
			failure = errors.Join(failure, os.NewSyscallError("getsockopt", err))
		case statistics.Drops > 0:
			failure = errors.Join(failure, fmt.Errorf("the kernel has dropped %d packets", statistics.Drops))
		}
	})
	return errors.Join(failure, err)
}

func (c *Capture) save(packet Packet, frame []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.packets = append(c.packets, packet)
	return c.writer.write(packet.Time, frame)
}

// end ends the recording. It is called only once.
func (c *Capture) end() error {
	time.Sleep(captureDelay)
	for _, link := range c.links {
		link.socket.SetReadDeadline(time.Now())
	}
	c.running.Wait()
	var errs []error
	for _, link := range c.links {
		errs = append(errs, link.err, link.socket.Close())
	}
	return errors.Join(append(errs, c.writer.flush(), c.output.Close())...)
}

// Packets ends the recording and returns all packets.
func (c *Capture) Packets(t testing.TB) []Packet {
	t.Helper()
	if err := c.stop(); err != nil {
		t.Fatalf("the recording of the packets is not complete: %v", err)
	}
	return c.packets
}

// CheckLeaks ends the recording. The client may only have sent packets to the given addresses, for example to the first
// hop, apart from those with which every computer finds the others in its network. Each other packet is an error.
//
// The client may also refuse packets that it has received. Its kernel does so if a server continues to send them after the
// end of a session.
//
// It is also an error if one of the addresses has not received any packet. Otherwise, a capture that does not work
// would look like a success.
func (c *Capture) CheckLeaks(t testing.TB, allowed ...netip.Addr) {
	t.Helper()
	c.checkLeaks(t, allowed, len(allowed))
}

// CheckLeaksToAny is like [Capture.CheckLeaks], but it is sufficient if one of the addresses has received packets. For
// example, Tor chooses the relays to which it connects.
func (c *Capture) CheckLeaksToAny(t testing.TB, allowed ...netip.Addr) {
	t.Helper()
	c.checkLeaks(t, allowed, 1)
}

// CheckPPPoE is like [Capture.CheckLeaks], but the client may only have used PPPoE connections, no matter to whom it has sent
// packets through them. It is an error if it has not used any.
func (c *Capture) CheckPPPoE(t testing.TB) {
	t.Helper()
	if err := findPPPoELeaks(c.Packets(t)); err != nil {
		t.Errorf("%v\nThe recording is in %s.", err, filepath.Base(c.path))
	}
}

func findPPPoELeaks(packets []Packet) error {
	others := slices.DeleteFunc(slices.Clone(packets), func(packet Packet) bool { return packet.PPP && packet.Destination.IsValid() })
	err := findLeaks(others, nil, 0)
	if len(others) == len(packets) {
		err = errors.Join(err, errors.New("the client has not used any PPPoE connection"))
	}
	return err
}

func (c *Capture) checkLeaks(t testing.TB, allowed []netip.Addr, required int) {
	t.Helper()
	if err := findLeaks(c.Packets(t), allowed, required); err != nil {
		t.Errorf("%v\nThe recording is in %s.", err, filepath.Base(c.path))
	}
}

// Clients ends the recording and returns the addresses from which packets have arrived at a port of the machine.
func (c *Capture) Clients(t testing.TB, port uint16) []netip.Addr {
	t.Helper()
	var clients []netip.Addr
	for _, packet := range c.Packets(t) {
		if source := packet.Source.Addr(); !packet.Sent && packet.Destination.Port() == port && !slices.Contains(clients, source) {
			clients = append(clients, source)
		}
	}
	return clients
}

// findLeaks returns an error if there are packets to other addresses than the allowed ones, or if fewer of these than required
// have received any.
func findLeaks(packets []Packet, allowed []netip.Addr, required int) error {
	var leaks []string
	reached, received := make(map[netip.Addr]bool), make(map[Datagram]bool)
	for _, packet := range packets {
		destination := packet.Destination.Addr()
		switch {
		case !packet.Sent:
			if packet.Protocol == unix.IPPROTO_UDP || packet.Protocol == unix.IPPROTO_TCP {
				received[Datagram{packet.Source, packet.Destination}] = true
			}
		case packet.isLocal() || received[packet.Refused]:
		case slices.Contains(allowed, destination):
			reached[destination] = true
		default:
			leaks = append(leaks, packet.String())
		}
	}
	var errs []error
	if len(leaks) > 0 {
		errs = append(errs, fmt.Errorf("the client has sent %d packets that it should not have sent:\n%s",
			len(leaks), strings.Join(leaks, "\n")))
	}
	if len(reached) < required {
		for _, address := range allowed {
			if !reached[address] {
				errs = append(errs, fmt.Errorf("the client has not sent any packet to %s", address))
			}
		}
	}
	return errors.Join(errs...)
}

// pcapWriter writes packets in the format of tcpdump.
type pcapWriter struct{ output *bufio.Writer }

func newPcapWriter(output io.Writer) *pcapWriter {
	w := &pcapWriter{bufio.NewWriter(output)}
	binary.Write(w.output, binary.LittleEndian, struct { // The next call reports an error.
		Magic                    uint32
		Major, Minor             uint16
		Zone, Accuracy           uint32
		SnapshotLength, LinkType uint32
	}{
		Magic: 0xa1b23c4d, // The times have nanoseconds.
		Major: 2, Minor: 4, SnapshotLength: captureLength,
		LinkType: 1, // Ethernet
	})
	return w
}

func (w *pcapWriter) write(now time.Time, frame []byte) error {
	content := frame[:min(len(frame), captureLength)]
	header := []uint32{uint32(now.Unix()), uint32(now.Nanosecond()), uint32(len(content)), uint32(len(frame))}
	if err := binary.Write(w.output, binary.LittleEndian, header); err != nil {
		return err
	}
	_, err := w.output.Write(content)
	return err
}

func (w *pcapWriter) flush() error { return w.output.Flush() }
