package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

// attempts is the number of repetitions for events whose order depends on chance.
const attempts = 100

// connect returns both ends of a new connection.
func connect(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	return connectWith(t, nil)
}

// connectWith does the same. The function can set options of both sockets.
func connectWith(t *testing.T, control func(network, address string, conn syscall.RawConn) error) (client, server *net.TCPConn) {
	t.Helper()
	config := net.ListenConfig{Control: control}
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialer := net.Dialer{Control: control}
	outgoing, err := dialer.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	client, server = outgoing.(*net.TCPConn), incoming.(*net.TCPConn)
	for _, conn := range []*net.TCPConn{client, server} {
		conn.SetDeadline(time.Now().Add(testTimeout))
		t.Cleanup(func() { conn.Close() })
	}
	return client, server
}

func newStream(t *testing.T, conn *net.TCPConn) *TCP {
	t.Helper()
	conn.SetDeadline(time.Time{})
	stream, err := NewTCP(conn)
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

// startRun connects both results with each other. The channel is closed when Run returns.
func startRun(t *testing.T) (first, second *net.TCPConn, ended chan struct{}) {
	t.Helper()
	first, a := connect(t)
	second, b := connect(t)
	streamA, streamB := newStream(t, a), newStream(t, b)
	ended = make(chan struct{})
	go func() {
		defer close(ended)
		Run(streamA, streamB)
		for _, conn := range []*net.TCPConn{a, b} {
			if err := conn.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
				t.Errorf("A connection is still open after the end: %v", err)
			}
		}
	}()
	return first, second, ended
}

func expectEnd(t *testing.T, ended chan struct{}) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(testTimeout):
		t.Error("The connections have not ended.")
	}
}

// reset ends a connection with an error for the other side.
func reset(conn *net.TCPConn) {
	conn.SetLinger(0)
	conn.Close()
}

// expect reads the whole stream. The last argument is the error at its end, or nil if it has to end regularly.
func expect(t *testing.T, conn net.Conn, want []byte, wantErr error) {
	t.Helper()
	if got, err := io.ReadAll(conn); !bytes.Equal(got, want) || !errors.Is(err, wantErr) {
		t.Errorf("got %d of %d bytes and the error %v, want %v", len(got), len(want), err, wantErr)
	}
}

func TestRun(t *testing.T) {
	first, second, ended := startRun(t)
	data := bytes.Repeat([]byte("0123456789"), 300_000)
	for _, direction := range []struct{ from, to *net.TCPConn }{{first, second}, {second, first}} {
		go func() {
			direction.from.Write(data)
			direction.from.CloseWrite() // The other direction continues.
		}()
		expect(t, direction.to, data, nil)
	}
	expectEnd(t, ended)
}

func TestRunReset(t *testing.T) {
	for _, exchange := range []bool{false, true} {
		first, second, ended := startRun(t)
		if exchange { // One direction has already ended.
			second.CloseWrite()
			expect(t, first, nil, nil)
		}
		reset(first)
		expect(t, second, nil, syscall.ECONNRESET)
		expectEnd(t, ended)
	}
}

// sendUntilError sends data all the time, like a client that uploads a file. The channel is closed after an error.
func sendUntilError(conn *net.TCPConn) <-chan struct{} {
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for data := make([]byte, 1000); ; {
			if _, err := conn.Write(data); err != nil {
				return
			}
		}
	}()
	return ended
}

// received returns the number of bytes that a connection has received. The regular end of the stream counts as one more.
// In contrast to an error, which the kernel reports only once, this is still known after an interruption.
func received(t *testing.T, conn *net.TCPConn) int {
	t.Helper()
	info, err := newStream(t, conn).info()
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Bytes_received)
}

func TestRunResetWhileSending(t *testing.T) {
	for range attempts {
		first, second, ended := startRun(t)
		sending := sendUntilError(second)
		if _, err := io.ReadFull(first, make([]byte, 10_000)); err != nil {
			t.Fatal(err)
		}
		reset(first)
		<-sending
		if n := received(t, second); n != 0 {
			t.Fatalf("The interruption looks like the end of the stream (%d).", n)
		}
		expectEnd(t, ended)
	}
}

// TestRunEarlyAnswer simulates a server that rejects a request and closes the connection while the client is sending.
func TestRunEarlyAnswer(t *testing.T) {
	answer := bytes.Repeat([]byte("answer"), 200_000) // The client does not receive so much before it starts to read.
	for _, complete := range []bool{false, true} {
		for range attempts / 4 {
			client, server, ended := startRun(t)
			sendUntilError(client)
			if _, err := io.ReadFull(server, make([]byte, 10_000)); err != nil {
				t.Fatal(err)
			}
			if _, err := server.Write(answer); err != nil {
				t.Fatal(err)
			}
			want := len(answer)
			if complete {
				server.CloseWrite()
				want++
			}
			waitFor(t, newStream(t, server).Delivered)
			reset(server)
			time.Sleep(10 * time.Millisecond)
			if got, _ := io.ReadAll(client); !bytes.Equal(got, answer) {
				t.Fatalf("The client has got %d of %d bytes.", len(got), len(answer))
			}
			if got := received(t, client); got != want {
				t.Fatalf("The kernel has received %d bytes including the end, want %d.", got, want)
			}
			expectEnd(t, ended)
		}
	}
}

// TestRunResetAfterEnd interrupts a connection after one direction has ended regularly. The other side notices it, although
// it does not send anything.
func TestRunResetAfterEnd(t *testing.T) {
	first, second, ended := startRun(t)
	first.CloseWrite()
	expect(t, second, nil, nil)
	select {
	case <-ended:
		t.Error("The other direction has ended, too.")
	case <-time.After(50 * time.Millisecond):
	}
	reset(first)
	stream := newStream(t, second)
	waitFor(t, func() bool {
		info, err := stream.info()
		return err == nil && info.State == unix.BPF_TCP_CLOSE
	})
	expectEnd(t, ended)
}

// scriptedStream is a connection in which everything happens at a given time.
type scriptedStream struct {
	Stream
	receive func() ([]byte, error)
	send    func([]byte) error
	reset   func()
}

func (s scriptedStream) Receive() ([]byte, error) { return s.receive() }
func (s scriptedStream) Send(data []byte) error   { return s.send(data) }
func (s scriptedStream) Reset()                   { s.reset() }
func (scriptedStream) CloseWrite() error          { return nil }
func (scriptedStream) Delivered() bool            { return true }
func (scriptedStream) Close() error               { return nil }

// TestRunLastData checks that a client gets everything that has arrived from a server, although it cannot send anything to
// the server any more.
func TestRunLastData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answers := []string{"first", "second"}
		var got []string
		client := scriptedStream{
			receive: func() ([]byte, error) { return TakeBuffer(), nil },
			send: func(data []byte) error {
				got = append(got, string(data))
				return nil
			},
			reset: func() { got = append(got, "reset") },
		}
		server := scriptedStream{
			receive: func() ([]byte, error) {
				time.Sleep(time.Second)
				if len(answers) == 0 {
					return nil, syscall.ECONNRESET
				}
				buffer := TakeBuffer()
				size := copy(buffer, answers[0])
				answers = answers[1:]
				return buffer[:size], nil
			},
			send:  func([]byte) error { return syscall.EPIPE },
			reset: func() {},
		}
		Run(client, server)
		if want := []string{"first", "second", "reset"}; !slices.Equal(slices.Compact(got), want) {
			t.Errorf("The client has got %q, want %q.", got, want)
		}
	})
}

// TestRunUnread makes sure that a client that does not read cannot delay the end of an interrupted connection forever.
func TestRunUnread(t *testing.T) {
	defer func(original time.Duration) { deliveryTimeout = original }(deliveryTimeout)
	deliveryTimeout = 200 * time.Millisecond
	client, server, ended := startRun(t)
	server.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	for data := make([]byte, 1<<20); ; {
		if _, err := server.Write(data); err != nil {
			break
		}
	}
	reset(server)
	client.Write([]byte("more")) // Only the direction to the server can notice the end.
	expectEnd(t, ended)
	if _, err := io.Copy(io.Discard, client); !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("got the error %v, want a reset", err)
	}
}

func TestRunUrgentData(t *testing.T) {
	first, second, ended := startRun(t)
	raw, err := first.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) {
		for _, part := range []struct {
			data  string
			flags int
		}{{"before", 0}, {"!", unix.MSG_OOB}, {"after", 0}} {
			if err := unix.Sendto(int(fd), []byte(part.data), part.flags, nil); err != nil {
				t.Error(err)
			}
		}
	})
	first.CloseWrite()
	expect(t, second, []byte("before!after"), nil)
	second.CloseWrite()
	expectEnd(t, ended)
}

// TestTCPReceive checks how a stream tells the regular end from an interruption while another goroutine sends data.
func TestTCPReceive(t *testing.T) {
	for _, regular := range []bool{false, true} {
		for range attempts {
			conn, other := connect(t)
			stream := newStream(t, conn)
			go func() {
				for data := make([]byte, 1000); stream.Send(data) == nil; {
				}
			}()
			if _, err := io.ReadFull(other, make([]byte, 10_000)); err != nil {
				t.Fatal(err)
			}
			if regular {
				other.CloseWrite()
			}
			reset(other)
			if data, err := stream.Receive(); data != nil || (err == io.EOF) != regular {
				t.Fatalf("got %d bytes and the error %v (regular end: %v)", len(data), err, regular)
			}
			stream.Close()
		}
	}
}

// TestTCPEnded checks that a stream knows when the other side cannot send anything any more.
func TestTCPEnded(t *testing.T) {
	for name, end := range map[string]func(stream *TCP, other *net.TCPConn){
		"regular":      func(_ *TCP, other *net.TCPConn) { other.CloseWrite() },
		"interruption": func(_ *TCP, other *net.TCPConn) { reset(other) },
		"closed":       func(stream *TCP, _ *net.TCPConn) { stream.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			conn, other := connect(t)
			stream := newStream(t, conn)
			stream.CloseWrite() // The other direction does not count.
			if expect(t, other, nil, nil); stream.Ended() {
				t.Error("The stream has ended too early.")
			}
			end(stream, other)
			waitFor(t, stream.Ended)
		})
	}
}

// TestTCPReceiveReason checks that Receive reports an interruption although the kernel has already told Send about it.
func TestTCPReceiveReason(t *testing.T) {
	conn, other := connect(t)
	stream := newStream(t, conn)
	stream.sending.Lock() // Send has not returned yet.
	reset(other)
	waitFor(t, stream.Ended)
	stream.socket.Control(func(fd uintptr) { unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR) }) // reports it only once
	time.AfterFunc(20*time.Millisecond, func() {
		stream.sendErr = syscall.ECONNRESET
		stream.sending.Unlock()
	})
	if data, err := stream.Receive(); data != nil || err != syscall.ECONNRESET {
		t.Errorf("got %q and the error %v", data, err)
	}
}

// TestTCPInterruption checks that a stream tells an interruption from the regular end of both directions.
func TestTCPInterruption(t *testing.T) {
	for name, test := range map[string]struct {
		end  func(stream *TCP, other *net.TCPConn)
		want bool
	}{
		"interruption": {func(_ *TCP, other *net.TCPConn) { reset(other) }, true},
		"regular end":  {func(stream *TCP, _ *net.TCPConn) { stream.CloseWrite() }, false},
		"closed":       {func(stream *TCP, _ *net.TCPConn) { stream.Close() }, false},
		"reset":        {func(stream *TCP, _ *net.TCPConn) { stream.Reset() }, false},
	} {
		t.Run(name, func(t *testing.T) {
			conn, other := connect(t)
			stream := newStream(t, conn)
			other.CloseWrite()
			if data, err := stream.Receive(); data != nil || err != io.EOF {
				t.Fatalf("got %q and the error %v", data, err)
			}
			interrupted := make(chan bool, 1)
			go func() { interrupted <- stream.AwaitInterruption() }()
			select {
			case <-interrupted:
				t.Fatal("The stream does not wait.")
			case <-time.After(20 * time.Millisecond):
			}
			test.end(stream, other)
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

// TestTCPEnd closes a connection in the same way as the kernel after the end of the current process.
func TestTCPEnd(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 100_000)
	for _, complete := range []bool{false, true} {
		conn, other := connect(t)
		stream := newStream(t, conn)
		if err := stream.Send(data); err != nil {
			t.Fatal(err)
		}
		if complete {
			if err := stream.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		conn.Close()
		got, err := io.ReadAll(other)
		if complete && (err != nil || !bytes.Equal(got, data)) {
			t.Errorf("got %d of %d bytes (%v)", len(got), len(data), err)
		}
		if !complete && !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("got the error %v, want a reset", err)
		}
	}
}
