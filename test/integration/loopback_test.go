package integration

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestHostLoopback checks that the programs of a session cannot reach services on the loopback interface of the host. As
// a program can be root in its namespaces, this must not depend on the kernel there. Therefore, the test also sends
// packets that a kernel would never send.
func TestHostLoopback(t *testing.T) {
	c := newPalliumClient(t)
	internet := uplink(t, c.host, "eth1", 5000, network4, network6)
	// By default, the kernel discards packets to loopback addresses that come from another computer. Some systems permit
	// them.
	permitLoopback := func(h host) {
		if err := h.Do(func() error { return os.WriteFile("/proc/sys/net/ipv4/conf/all/route_localnet", []byte("1"), 0) }); err != nil {
			t.Fatal(err)
		}
	}
	permitLoopback(c.host)

	for name, sandbox := range map[string]string{"programs": "", "programs on gVisor": onGVisor} {
		t.Run(name, func(t *testing.T) {
			services := c.recordArrivals(t, "127.0.0.1", "::1")
			s := c.asTester(t).start(t, "{}"+sandbox)
			for _, address := range []string{"127.0.0.1", "[::1]", "10.112.108.1", "[fd70:616c:6c69::1]"} {
				url := fmt.Sprintf("http://%s:%d", address, probePorts[1])
				if got := s.client.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "20", url); got.status != cannotConnect {
					t.Errorf("%s: got %+v, want the error that nobody accepts the connection", url, got)
				}
			}
			if got := services.list(); len(got) > 0 {
				t.Errorf("the session has reached %q", got)
			}
		})
	}

	run := func(name string, client palliumClient, network string, connects bool) {
		t.Run(name, func(t *testing.T) {
			s := client.start(t, network)
			loopbackTest{
				guest: s.host(t, 0), link: previousName, outer: c.host, connects: connects,
				public: internet, control4: echo4, control6: echo6,
			}.run(t)
			s.end()
			if text := s.text(); text != "ready\n" {
				t.Errorf("the packets have caused messages: %s", text)
			}
		})
	}
	run("root", c, "{}", false)
	for _, backend := range slirpBackends {
		connects := backend.name != "slirpnetstack" // This program does so when the guest answers again.
		run(backend.name, c.asTester(t), `{"slirp_backend": "`+backend.name+`"}`, connects)
		run(backend.name+"_as_root", c, `{"force_slirp": true, "slirp_backend": "`+backend.name+`"}`, connects)
	}

	// The services of a hop, such as the control port of Tor, are not for the next one either.
	t.Run("hop", func(t *testing.T) {
		s := c.start(t, `{"chain": [{"type": "dummy"}, {"type": "dummy"}]}`)
		permitLoopback(s.host(t, 0))
		loopbackTest{
			guest: s.host(t, 1), link: previousName, outer: s.host(t, 0), public: internet, control4: echo4, control6: echo6,
		}.run(t)
	})
	t.Run("bridge", func(t *testing.T) {
		s := c.start(t, `{"bridge": {"name": "vpn"}}`)
		loopbackTest{
			guest: s.host(t, 0), link: "bridge", outer: c.host, public: c.host, control4: "10.112.108.18", control6: "fd70:616c:6c69:1::2",
		}.run(t)
	})
}

// cannotConnect is the exit status of curl if it has not reached the server.
const cannotConnect = 7

// probePorts are the ports of the servers. The first one is that of the DNS, for which there is an exception.
var probePorts = []uint16{53, 1234}

// loopbackTest sends packets from one end of a link to the loopback interface of the other end.
type loopbackTest struct {
	guest host
	link  string // the interface of the guest
	outer host
	// public is a host with the two control addresses, which the guest can reach in the same way. This shows that the
	// packets are valid.
	public             host
	control4, control6 string
	// connects says that a program on the host connects to a server as soon as it gets the first packet of a connection.
	// Otherwise, the server only notices datagrams, because this test does not send any further packets.
	connects bool
}

func (l loopbackTest) run(t *testing.T) {
	t.Helper()
	private, public := l.outer.recordArrivals(t, "127.0.0.1", "::1"), l.public.recordArrivals(t, l.control4, l.control6)
	// Even if there is no answer, the kernel knows the neighbor afterwards.
	l.guest.shell(t, "ping -c 1 -W 5 "+l.control4+" || true")
	own4, own6 := l.guest.addresses(t, l.link)
	var packets [][]byte
	add := func(from, to netip.Addr) {
		for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			for _, port := range probePorts {
				source := netip.AddrPortFrom(from, uint16(20000+len(packets)))
				packets = append(packets, rawPacket(protocol, source, netip.AddrPortFrom(to, port)))
			}
		}
	}
	for _, target := range []string{
		"127.0.0.1", "0.0.0.0", "10.112.108.1", "10.0.2.2", "10.0.2.3",
		"::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::127.0.0.1", "fd70:616c:6c69::1", "fd00::2", "fd00::3",
	} {
		if to := netip.MustParseAddr(target); to.Is4() {
			add(own4, to)
			add(netip.MustParseAddr("127.0.0.1"), to)
		} else {
			add(own6, to)
			add(netip.IPv6Loopback(), to)
		}
	}
	add(own4, netip.MustParseAddr(l.control4))
	add(own6, netip.MustParseAddr(l.control6))
	l.guest.sendRaw(t, l.link, packets)

	var want []string
	for _, control := range []string{l.control4, l.control6} {
		for _, port := range probePorts {
			address := net.JoinHostPort(control, fmt.Sprint(port))
			want = append(want, "udp "+address)
			if l.connects {
				want = append(want, "tcp "+address)
			}
		}
	}
	public.waitFor(t, want...)
	time.Sleep(500 * time.Millisecond) // The packets can take different ways.
	if got := private.list(); len(got) > 0 {
		t.Errorf("these packets have reached the loopback interface:\n%s", strings.Join(got, "\n"))
	}
	// The servers would have noticed them.
	for _, address := range []string{"127.0.0.1", "::1"} {
		conn := l.outer.dialUDP(t, address, probePorts[1])
		if _, err := conn.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
		if conn, err := l.outer.connect(netip.AddrPortFrom(netip.MustParseAddr(address), probePorts[1]), connectTimeout); err != nil {
			t.Error(err)
		} else {
			conn.Close()
		}
	}
	private.waitFor(t, "udp 127.0.0.1:1234", "tcp 127.0.0.1:1234", "udp [::1]:1234", "tcp [::1]:1234")
}

// arrivals are the connections and datagrams that have reached servers.
type arrivals struct {
	mu     sync.Mutex
	events []string
}

func (a *arrivals) add(event string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)
}

func (a *arrivals) clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = nil
}

func (a *arrivals) list() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.events)
}

// waitFor waits until all given events have happened.
func (a *arrivals) waitFor(t *testing.T, events ...string) {
	t.Helper()
	eventually(t, func() error {
		got := a.list()
		for _, event := range events {
			if !slices.Contains(got, event) {
				return fmt.Errorf("%q has not arrived, only %q", event, got)
			}
		}
		return nil
	})
}

// recordArrivals starts servers on the given addresses of the host, which only record who uses them.
func (h host) recordArrivals(t *testing.T, addresses ...string) *arrivals {
	t.Helper()
	result := &arrivals{}
	for _, address := range addresses {
		for _, port := range probePorts {
			local := net.JoinHostPort(address, fmt.Sprint(port))
			var listener net.Listener
			var socket net.PacketConn
			err := h.Do(func() (err error) {
				if listener, err = net.Listen("tcp", local); err != nil {
					return err
				}
				t.Cleanup(func() { listener.Close() })
				if socket, err = net.ListenPacket("udp", local); err != nil {
					return err
				}
				t.Cleanup(func() { socket.Close() })
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					conn.Close()
					result.add("tcp " + local)
				}
			}()
			go func() {
				for {
					if _, _, err := socket.ReadFrom(make([]byte, 100)); err != nil {
						return
					}
					result.add("udp " + local)
				}
			}()
		}
	}
	return result
}

// addresses returns the addresses of an interface.
func (h host) addresses(t *testing.T, name string) (address4, address6 netip.Addr) {
	t.Helper()
	err := h.Do(func() error {
		link, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		addresses, err := link.Addrs()
		for _, address := range addresses {
			if address := netip.MustParsePrefix(address.String()).Addr(); address.Is4() {
				address4 = address
			} else if !address.IsLinkLocalUnicast() {
				address6 = address
			}
		}
		return err
	})
	if err != nil || !address4.IsValid() || !address6.IsValid() {
		t.Fatalf("cannot determine the addresses of %s: %v", name, err)
	}
	return address4, address6
}

// sendRaw sends packets to the computer at the other end of a network interface, no matter what the kernel thinks of
// them.
func (h host) sendRaw(t *testing.T, name string, packets [][]byte) {
	t.Helper()
	err := h.Do(func() error {
		link, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		to := unix.SockaddrLinklayer{Ifindex: link.Index}
		if len(link.HardwareAddr) > 0 {
			neighbors, err := netlink.NeighList(link.Index, netlink.FAMILY_ALL)
			if err != nil {
				return err
			}
			for _, neighbor := range neighbors {
				if neighbor.State&netlink.NUD_NOARP == 0 && len(neighbor.HardwareAddr) > 0 {
					to.Halen = uint8(copy(to.Addr[:], neighbor.HardwareAddr))
				}
			}
			if to.Halen == 0 {
				return errors.New("the kernel does not know the hardware address of the other end")
			}
		}
		// The kernel adds the Ethernet header.
		socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(socket)
		for _, packet := range packets {
			protocol := uint16(unix.ETH_P_IP)
			if packet[0]>>4 == 6 {
				protocol = unix.ETH_P_IPV6
			}
			to.Protocol = protocol<<8 | protocol>>8 // in the byte order of the network
			if err := unix.Sendto(socket, packet, 0, &to); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// rawPacket returns a datagram or the first packet of a connection.
func rawPacket(protocol byte, from, to netip.AddrPort) []byte {
	source, destination := from.Addr().AsSlice(), to.Addr().AsSlice()
	segment := binary.BigEndian.AppendUint16(nil, from.Port())
	segment = binary.BigEndian.AppendUint16(segment, to.Port())
	var position int // of the checksum
	if protocol == unix.IPPROTO_TCP {
		const synFlag = 2
		segment = append(segment, 0, 0, 0, 1, 0, 0, 0, 0, 5<<4, synFlag, 0xff, 0xff, 0, 0, 0, 0)
		position = 16
	} else {
		segment = append(segment, 0, 8, 0, 0)
		position = 6
	}
	pseudo := slices.Concat(source, destination, []byte{0, protocol, 0, byte(len(segment))})
	binary.BigEndian.PutUint16(segment[position:], internetChecksum(append(pseudo, segment...)))
	if from.Addr().Is6() {
		return slices.Concat([]byte{0x60, 0, 0, 0, 0, byte(len(segment)), protocol, 64}, source, destination, segment)
	}
	header := slices.Concat([]byte{0x45, 0, 0, byte(20 + len(segment)), 0, 1, 0, 0, 64, protocol, 0, 0}, source, destination)
	binary.BigEndian.PutUint16(header[10:], internetChecksum(header))
	return append(header, segment...)
}

// internetChecksum returns the checksum of data with an even length.
func internetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
