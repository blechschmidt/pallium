package netstack

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// behindGate takes the packets that pass a gate.
type behindGate struct {
	stack.NetworkDispatcher
	passed chan struct{}
}

// DeliverNetworkPacket implements [stack.NetworkDispatcher].
func (b behindGate) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	b.passed <- struct{}{}
}

// TestGate checks how long a gate holds back the packets of a program.
func TestGate(t *testing.T) {
	const never = time.Duration(-1)
	program, server := netip.AddrPortFrom(versions[0].program.Addr(), 1234), versions[0].server()
	previous := connectionRequest{stack.TransportEndpointID{Local: server, Remote: program}, 1}
	nothing := func(*connections) {}
	request := func(c *connections) { c.begin(previous) }
	answer := func(c *connections) {
		c.begin(previous)
		c.beginAnswer(previous)
	}
	end := func(c *connections) {
		answer(c)
		time.AfterFunc(5*removalInterval-1, func() { c.end(previous.id) })
	}
	for name, test := range map[string]struct {
		before   func(*connections) // what has happened with the previous connection
		waiting  int64              // the number of other packets that the gate holds back
		flags    header.TCPFlags    // in addition to that of a request
		sequence uint32
		want     time.Duration // the time after which the packet passes
	}{
		"first connection": {nothing, 0, 0, 2, 0},
		"without answer":   {request, 0, 0, 2, 0},
		"repeated request": {answer, 0, 0, previous.sequence, 0},
		"other packet":     {answer, 0, flagAck, 2, 0},
		"next connection":  {end, maxAttempts - 1, 0, 2, 5 * removalInterval},
		"without end":      {answer, 0, 0, 2, removalTimeout},
		"too many packets": {end, maxAttempts, 0, 2, never},
	} {
		t.Run(name, func(t *testing.T) {
			s := stack.New(stack.Options{})
			defer s.Close()
			synctest.Test(t, func(t *testing.T) {
				connections := newConnections(&netStack{stack: s})
				gate := newGate(channel.New(0, testMTU, ""), connections)
				behind := behindGate{passed: make(chan struct{}, 1)}
				gate.Attach(behind)
				gate.waiting.Store(test.waiting)
				start := time.Now()
				test.before(connections)
				pkt := fromProgram(newSegment(program, server, flagSyn|test.flags, test.sequence, 0), program, server)
				gate.DeliverNetworkPacket(header.IPv4ProtocolNumber, pkt)
				got := never
				select {
				case <-behind.passed:
					got = time.Since(start)
				case <-time.After(time.Minute):
				}
				if got != test.want {
					t.Errorf("The packet passes after %v, want %v.", got, test.want)
				}
				synctest.Wait()
				if waiting := gate.waiting.Load(); waiting != test.waiting {
					t.Errorf("The number of waiting packets is %d, want %d.", waiting, test.waiting)
				}
			})
		})
	}
}

func TestConnectionRequestOf(t *testing.T) {
	const sequence = 0x12345678
	parse := func(packet []byte) (connectionRequest, bool) {
		return connectionRequestOf(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)}))
	}
	for _, v := range versions {
		t.Run(v.name, func(t *testing.T) {
			program, server := netip.AddrPortFrom(v.program.Addr(), 1234), v.server()
			newPacket := func(flags header.TCPFlags) []byte {
				content := fromProgram(newSegment(program, server, flags, sequence, 0), program, server).ToBuffer()
				return content.Flatten()
			}
			want := connectionRequest{stack.TransportEndpointID{Local: server, Remote: program}, sequence}
			requests := map[string][]byte{
				"request": newPacket(flagSyn), "congestion notification": newPacket(flagSyn | header.TCPFlagEce | header.TCPFlagCwr),
				"data": append(newPacket(flagSyn), make([]byte, 1000)...),
			}
			others := map[string][]byte{
				"answer": newPacket(flagSyn | flagAck), "data": newPacket(flagAck | header.TCPFlagPsh),
				"end": newPacket(header.TCPFlagFin | flagAck), "reset": newPacket(flagReset),
				"nothing": nil, "other version": append([]byte{0x50}, newPacket(flagSyn)[1:]...),
			}
			udp := newPacket(flagSyn)
			if v.program.Addr().Is4() {
				// The header can contain options of up to 40 bytes.
				packet, options := newPacket(flagSyn), make([]byte, header.IPv4MaximumOptionsSize)
				packet = slices.Insert(packet, header.IPv4MinimumSize, options...)
				packet[0] = header.IPv4Version<<4 | header.IPv4MaximumHeaderSize/4
				header.IPv4(packet).SetTotalLength(uint16(len(packet)))
				requests["options"] = packet
				header.IPv4(udp)[9] = uint8(header.UDPProtocolNumber)
				fragment := newPacket(flagSyn)
				header.IPv4(fragment).SetFlagsFragmentOffset(0, 8)
				others["fragment"] = fragment
			} else {
				header.IPv6(udp).SetNextHeader(uint8(header.UDPProtocolNumber))
			}
			others["UDP"] = udp
			for name, packet := range requests {
				if got, ok := parse(packet); !ok || got != want {
					t.Errorf("%s: got %+v (%v), want %+v", name, got, ok, want)
				}
			}
			for name, packet := range others {
				if got, ok := parse(packet); ok {
					t.Errorf("%s: got %+v", name, got)
				}
			}
			// Programs can also send incomplete packets, whose header can contain the wrong or the right size.
			for size := range newPacket(flagSyn) {
				packet := newPacket(flagSyn)[:size]
				if got, ok := parse(packet); ok {
					t.Errorf("got %+v for the first %d bytes", got, size)
				}
				switch {
				case v.program.Addr().Is4() && size >= header.IPv4MinimumSize:
					header.IPv4(packet).SetTotalLength(uint16(size))
				case v.program.Addr().Is6() && size >= header.IPv6MinimumSize:
					header.IPv6(packet).SetPayloadLength(uint16(size - header.IPv6MinimumSize))
				}
				if got, ok := parse(packet); ok {
					t.Errorf("got %+v for a packet of %d bytes", got, size)
				}
			}
		})
	}
}

// promptDevice calls a function with each answer of the stack before the latter continues.
type promptDevice struct {
	testDevice
	onAnswer func(header.TCP)
}

// newPromptDevice starts a stack with the given DNS server.
func newPromptDevice(t *testing.T, server netip.AddrPort) *promptDevice {
	t.Helper()
	device := &promptDevice{testDevice: testDevice{channel.New(0, testMTU, "")}}
	s, err := newStack(device, newConfig(server))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stack.Close)
	return device
}

// WritePackets implements [stack.LinkWriter].
func (d *promptDevice) WritePackets(packets stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range packets.AsSlice() {
		d.onAnswer(segmentOf(pkt))
	}
	return packets.Len(), nil
}

const flagSyn, flagAck, flagReset = header.TCPFlagSyn, header.TCPFlagAck, header.TCPFlagRst

// send sends a packet of a program that always uses the same port.
func (v version) send(device testDevice, flags header.TCPFlags, sequence, acknowledgment uint32) {
	program := netip.AddrPortFrom(v.program.Addr(), 1234)
	device.inject(newSegment(program, v.server(), flags, sequence, acknowledgment), program, v.server())
}

// TestTCPNextRequest reacts to the answers of the stack as quickly as possible: The program interrupts its connection,
// and uses the same port for the next one, before the stack has finished the answer to the previous request.
func TestTCPNextRequest(t *testing.T) {
	for name, want := range map[string]header.TCPFlags{"accepted": flagSyn | flagAck, "refused": flagReset | flagAck} {
		t.Run(name, func(t *testing.T) {
			forEachVersion(t, func(t *testing.T, v version) {
				server := unusedPort(t, "tcp", v.loopback)
				if name == "accepted" {
					listener, err := net.Listen("tcp", net.JoinHostPort(v.loopback.String(), "0"))
					if err != nil {
						t.Fatal(err)
					}
					defer listener.Close()
					server = listener.Addr().(*net.TCPAddr).AddrPort()
				}
				device := newPromptDevice(t, server)
				type answer struct {
					flags          header.TCPFlags
					acknowledgment uint32
				}
				const requests = 10
				answers, number := make(chan answer, 2*requests), uint32(1)
				device.onAnswer = func(segment header.TCP) {
					answers <- answer{segment.Flags(), segment.AckNumber()}
					switch segment.Flags() {
					case flagSyn | flagAck:
						v.send(device.testDevice, flagAck, segment.AckNumber(), segment.SequenceNumber()+1)
						v.send(device.testDevice, flagReset, segment.AckNumber(), 0)
					case flagReset | flagAck: // The server has refused the connection.
					default: // The stack has ended before it has processed all packets.
						return
					}
					if number++; number <= requests {
						v.send(device.testDevice, flagSyn, number*1000, 0)
					}
				}
				v.send(device.testDevice, flagSyn, 1000, 0)
				for i := range uint32(requests) {
					select {
					case got := <-answers:
						if want := (answer{want, (i+1)*1000 + 1}); got != want {
							t.Fatalf("got the answer %+v to the request %d, want %+v", got, i+1, want)
						}
					case <-time.After(testTimeout):
						t.Fatalf("There is no answer to the request %d.", i+1)
					}
				}
			})
		})
	}
}

// TestTCPRepeatedRequest repeats a request while the stack answers it, like a kernel that has waited for too long. After
// the end of the connection, the server must not get another one.
func TestTCPRepeatedRequest(t *testing.T) {
	v := versions[0]
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(v.loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	device := newPromptDevice(t, listener.Addr().(*net.TCPAddr).AddrPort())
	var answered atomic.Bool
	device.onAnswer = func(segment header.TCP) {
		if answered.Swap(true) {
			return
		}
		v.send(device.testDevice, flagSyn, 1000, 0)
		v.send(device.testDevice, flagAck, 1001, segment.SequenceNumber()+1)
		v.send(device.testDevice, flagReset, 1001, 0)
	}
	v.send(device.testDevice, flagSyn, 1000, 0)
	listener.SetDeadline(time.Now().Add(testTimeout))
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	listener.SetDeadline(time.Now().Add(100 * time.Millisecond))
	if conn, err := listener.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
		conn.Close()
		t.Errorf("There is a second connection (%v).", err)
	}
}

// TestTCPLostConnection requests a connection while the stack still has another one with the same addresses, and nothing
// ends the latter. The kernel of a program can lose a connection without telling the other side.
func TestTCPLostConnection(t *testing.T) {
	v := versions[0]
	listener, err := net.Listen("tcp", net.JoinHostPort(v.loopback.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	device := newTestDevice(t, listener.Addr().(*net.TCPAddr).AddrPort())
	expect := func(flags header.TCPFlags, acknowledgment uint32) header.TCP {
		t.Helper()
		answer := segmentOf(device.read(t))
		if answer.Flags() != flags || answer.AckNumber() != acknowledgment {
			t.Fatalf("got the flags %v and the acknowledgment %d, want %v and %d",
				answer.Flags(), answer.AckNumber(), flags, acknowledgment)
		}
		return answer
	}
	v.send(device, flagSyn, 1000, 0)
	v.send(device, flagAck, 1001, expect(flagSyn|flagAck, 1001).SequenceNumber()+1)

	start := time.Now()
	v.send(device, flagSyn, 5000, 0)
	question := expect(flagAck, 1001) // It is about the previous connection.
	if elapsed := time.Since(start); elapsed < removalTimeout {
		t.Errorf("The stack has waited only for %v.", elapsed)
	}
	v.send(device, flagReset, question.AckNumber(), 0) // This is what the kernel answers. It also repeats the request.
	v.send(device, flagSyn, 5000, 0)
	expect(flagSyn|flagAck, 5001)
}
