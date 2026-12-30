package netstack

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// connectInside connects a program with a stack that does not pass anything on. The last result is the connection in the
// kernel of the program.
func connectInside(t *testing.T) (stream *inside, program *gonet.TCPConn, kernel *tcp.Endpoint) {
	t.Helper()
	inner, outer := newDevices(t)
	link, err := newDevice(outer, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newStack(link, newConfig(netip.AddrPort{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stack.Close)
	streams := make(chan *inside, 1)
	forwarder := tcp.NewForwarder(s.stack, 0, 1, func(request *tcp.ForwarderRequest) {
		stream, err := newInside(request)
		if err != nil {
			t.Error(err)
		}
		streams <- stream
	})
	s.stack.SetTransportProtocolHandler(header.TCPProtocolNumber, forwarder.HandlePacket)
	go link.receive()
	programs := newProgramsAt(t, inner)
	moderate := tcpip.TCPModerateReceiveBufferOption(false) // The kernel of the program always takes the same.
	if err := programs.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate); err != nil {
		t.Fatal(err)
	}
	if program, err = dialTCP(t, programs, versions[0].server()); err != nil {
		t.Fatal(err)
	}
	return <-streams, program, onlyEndpoint(t, programs)
}

// window is the number of bytes that the kernel of a program takes although the program does not read them.
const window = 512 << 10

// unread returns the number of bytes that a program has received from the network, but not read.
func unread(t *testing.T, kernel *tcp.Endpoint) int {
	t.Helper()
	size, err := kernel.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
	if err != nil {
		t.Fatal(err)
	}
	return size
}

// TestInsideDelivery checks that a stream knows whether the program has received everything.
func TestInsideDelivery(t *testing.T) {
	stream, program, _ := connectInside(t)
	if !stream.Delivered() {
		t.Error("Data is missing although there is none.")
	}
	data := make([]byte, 2*window)
	rand.NewChaCha8([32]byte{}).Read(data)
	if err := stream.Send(data); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	var wrong atomic.Int32
	var directions sync.WaitGroup
	for range 2 { // After an interruption, both directions of a connection ask this at the same time.
		directions.Go(func() {
			for range 20_000 {
				if stream.Delivered() {
					wrong.Add(1)
				}
			}
		})
	}
	if directions.Wait(); wrong.Load() > 0 {
		t.Errorf("The program does not read, but it has received everything according to %d answers.", wrong.Load())
	}
	if stream.CloseWrite(); stream.Delivered() {
		t.Error("The program does not read, but it has received the end of the stream.")
	}
	got := make([]byte, len(data))
	if _, err := io.ReadFull(program, got); err != nil || !bytes.Equal(got, data) {
		t.Errorf("The program has got something else (%v).", err)
	}
	waitFor(t, stream.Delivered)
}

// TestInsideDeliveryLock checks that a stream does not look for missing data while somebody else uses the connection. For
// this, it changes the limit of the send buffer for a moment, which must not affect others.
func TestInsideDeliveryLock(t *testing.T) {
	stream, _, _ := connectInside(t)
	stream.endpoint.LockUser()
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		stream.Delivered()
	}()
	select {
	case <-answered:
		t.Error("The stream has not waited.")
	case <-time.After(20 * time.Millisecond):
	}
	stream.endpoint.UnlockUser()
	<-answered
}

// TestInsideBacklog checks how much the stack keeps for a program that does not read anything.
func TestInsideBacklog(t *testing.T) {
	// The buffers have space for the last piece, although the program does not read it. It does not fill them completely,
	// because the stack only says that there is space as soon as half of its buffer is free.
	const lastPiece = sendBufferSize * 3 / 4
	for _, test := range []struct {
		name               string
		size, count, limit int
	}{
		{"large pieces", 64 << 10, 64, sendBufferSize},
		{"small pieces", 1, 10_000, maxPieces + maxBacklog}, // Each of them needs several hundred bytes in addition.
	} {
		t.Run(test.name, func(t *testing.T) {
			stream, program, kernel := connectInside(t)
			data := make([]byte, window+test.size*test.count)
			rand.NewChaCha8([32]byte{}).Read(data)
			var sent atomic.Int64
			go func() {
				pieces := slices.AppendSeq([][]byte{data[:window]}, slices.Chunk(data[window:], test.size))
				for _, piece := range append(pieces, make([]byte, lastPiece)) {
					if stream.Send(piece) != nil {
						return // Data is missing then.
					}
					sent.Add(int64(len(piece)))
				}
			}()
			waitFor(t, func() bool { return sent.Load() >= window })
			for last := int64(-1); sent.Load() != last; time.Sleep(50 * time.Millisecond) {
				last = sent.Load()
			}
			// Some data can still be on its way to the kernel of the program.
			kept := func() int { return int(sent.Load()) - unread(t, kernel) }
			for deadline := time.Now().Add(testTimeout); kept() > test.limit; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Errorf("The stack keeps %d bytes, want at most %d.", kept(), test.limit)
					break
				}
			}
			got := make([]byte, len(data))
			if _, err := io.ReadFull(program, got); err != nil || !bytes.Equal(got, data) {
				t.Errorf("The program has got something else (%v).", err)
			}
			waitFor(t, func() bool { return int(sent.Load()) == len(data)+lastPiece })
			if size := stream.endpoint.SocketOptions().GetSendBufferSize(); size != sendBufferSize {
				t.Errorf("The stack has changed the size of its buffer to %d.", size)
			}
		})
	}
}

// TestInsideReset checks that both directions of a stream notice when the program interrupts the connection.
func TestInsideReset(t *testing.T) {
	stream, _, kernel := connectInside(t)
	if stream.Ended() {
		t.Error("The connection has already ended.")
	}
	kernel.Abort()
	waitFor(t, stream.Ended)
	// The stack reports the reason only once.
	for range 2 {
		if err := stream.Send([]byte("data")); err == nil {
			t.Error("The stream sends data.")
		}
		if data, err := stream.Receive(); data != nil || err == nil || err == io.EOF {
			t.Errorf("got %q and the error %v", data, err)
		}
	}
	if !stream.Delivered() {
		t.Error("There is still something to deliver.")
	}
}

// TestInsideResetAfterEnd checks that a program gets everything that precedes the end of the stream, although the connection is
// reset before it reads the data.
func TestInsideResetAfterEnd(t *testing.T) {
	data := make([]byte, 2*window)
	rand.NewChaCha8([32]byte{}).Read(data)
	for _, complete := range []bool{false, true} {
		stream, program, kernel := connectInside(t)
		if err := stream.Send(data); err != nil {
			t.Fatal(err)
		}
		if complete {
			stream.CloseWrite()
		}
		waitFor(t, func() bool { return unread(t, kernel) > 0 })
		stream.Reset()
		got, err := io.ReadAll(program)
		if complete && (err != nil || !bytes.Equal(got, data)) {
			t.Errorf("The program has got %d of %d bytes (%v).", len(got), len(data), err)
		}
		if !complete && err == nil {
			t.Error("The program mistakes the data for complete.")
		}
	}
}

// TestInsideInterruption checks that a stream tells an interruption from the regular end of both directions.
func TestInsideInterruption(t *testing.T) {
	for name, test := range map[string]struct {
		end  func(stream *inside, kernel *tcp.Endpoint)
		want bool
	}{
		"interruption": {func(_ *inside, kernel *tcp.Endpoint) { kernel.Abort() }, true},
		"regular end":  {func(stream *inside, _ *tcp.Endpoint) { stream.CloseWrite() }, false},
		"closed":       {func(stream *inside, _ *tcp.Endpoint) { stream.Close() }, false},
		"reset":        {func(stream *inside, _ *tcp.Endpoint) { stream.Reset() }, false},
	} {
		t.Run(name, func(t *testing.T) {
			stream, program, kernel := connectInside(t)
			program.CloseWrite()
			if data, err := stream.Receive(); data != nil || err != io.EOF || !stream.Ended() {
				t.Fatalf("got %q and the error %v", data, err)
			}
			interrupted := make(chan bool, 1)
			go func() { interrupted <- stream.AwaitInterruption() }()
			select {
			case <-interrupted:
				t.Fatal("The stream does not wait.")
			case <-time.After(20 * time.Millisecond):
			}
			test.end(stream, kernel)
			select {
			case got := <-interrupted:
				if got != test.want {
					t.Errorf("got %v, want %v", got, test.want)
				}
			case <-time.After(testTimeout):
				t.Error("The stream still waits.")
			}
		})
	}
}
