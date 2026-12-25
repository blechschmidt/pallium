package netstack

import (
	"bytes"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// slowStack takes the packets of a device, but needs the permission of the test to finish processing them.
type slowStack struct {
	stack.NetworkDispatcher
	started, finish chan struct{}
}

// DeliverNetworkPacket implements [stack.NetworkDispatcher].
func (s slowStack) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	s.started <- struct{}{}
	<-s.finish
}

// TestDeviceIdle checks that a device is not idle as long as there is a packet that the stack has not processed.
func TestDeviceIdle(t *testing.T) {
	inner, outer := newDevices(t)
	device, err := newDevice(outer, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	if !device.idle() {
		t.Error("The device is not idle although there is no packet.")
	}
	packet := make([]byte, header.IPv4MinimumSize)
	packet[0] = header.IPv4Version<<4 | header.IPv4MinimumSize/4
	if _, err := inner.Write(packet); err != nil {
		t.Fatal(err)
	}
	if device.idle() {
		t.Error("The device is idle although nobody has read the packet.")
	}
	slow := slowStack{started: make(chan struct{}), finish: make(chan struct{})}
	device.Attach(slow)
	go device.receive()
	<-slow.started
	idle := make(chan bool, 1)
	go func() { idle <- device.idle() }()
	var answer bool
	select {
	case answer = <-idle:
		t.Error("The answer does not wait for the stack.")
		close(slow.finish)
	case <-time.After(20 * time.Millisecond):
		close(slow.finish)
		answer = <-idle
	}
	if !answer {
		t.Error("The device is not idle although the stack has processed the packet.")
	}
}

// TestDeviceParts sends packets that consist of more parts than a system call accepts, such as many small messages.
func TestDeviceParts(t *testing.T) {
	inner, outer := newDevices(t)
	device, err := newDevice(outer, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{1, maxParts - 1, maxParts, maxParts + 1, testMTU} {
		var payload buffer.Buffer
		want := make([]byte, count)
		for i := range want {
			want[i] = byte(i)
			part := buffer.MakeWithData(want[i : i+1])
			payload.Merge(&part)
		}
		var packets stack.PacketBufferList
		packets.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: payload}))
		if n, err := device.WritePackets(packets); n != 1 || err != nil {
			t.Errorf("%d parts: sent %d packets (%v)", count, n, err)
			continue
		}
		got := make([]byte, testMTU+1)
		if size, err := inner.Read(got); err != nil || !bytes.Equal(got[:size], want) {
			t.Errorf("%d parts: got %d bytes (%v)", count, size, err)
		}
	}
}
