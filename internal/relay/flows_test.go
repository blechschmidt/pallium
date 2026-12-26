package relay

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const testTimeout = 10 * time.Second

type udpFlow = Flow[*net.UDPConn]

func listen() (*net.UDPConn, error) {
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

// getFlow returns the flow with the key. Its packets are ignored.
func getFlow(t *testing.T, flows *Flows[int, *net.UDPConn], key int) *udpFlow {
	t.Helper()
	flow, err := flows.Get(key, listen, func(f *udpFlow) error {
		_, err := f.Conn.Read(make([]byte, 1))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return flow
}

// hasEnded returns a condition that says whether a flow has closed its socket.
func hasEnded(f *udpFlow) func() bool {
	return func() bool { return errors.Is(f.Conn.SetWriteDeadline(time.Now()), net.ErrClosed) }
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(testTimeout); !condition(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("This takes too long.")
		}
	}
}

func TestFlowLimit(t *testing.T) {
	flows := NewFlows[int, *net.UDPConn](1)
	flows.limit = 2
	first, second := getFlow(t, flows, 1), getFlow(t, flows, 2)
	first.Continue()
	if getFlow(t, flows, 1) != first || getFlow(t, flows, 2) != second {
		t.Error("The flows do not remain the same.")
	}
	third := getFlow(t, flows, 3)
	waitFor(t, hasEnded(second))
	if getFlow(t, flows, 1) != first || getFlow(t, flows, 3) != third {
		t.Error("Another flow than the oldest one has ended.")
	}
	if len(flows.active) != 2 {
		t.Errorf("There are %d flows.", len(flows.active))
	}
}

// TestFlowFiles checks that the flows leave files for other purposes.
func TestFlowFiles(t *testing.T) {
	var before unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &before); err != nil {
		t.Fatal(err)
	}
	defer unix.Setrlimit(unix.RLIMIT_NOFILE, &before)
	for _, test := range []struct {
		available uint64
		files     int
		want      int
	}{{200, 1, 100}, {200, 2, 50}, {before.Max, 1, int(min(before.Max/2, maxFlows))}} {
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: test.available, Max: before.Max}); err != nil {
			t.Fatal(err)
		}
		if got := NewFlows[int, *net.UDPConn](test.files).limit; got != test.want {
			t.Errorf("got a limit of %d for %d files and %d per flow, want %d", got, test.available, test.files, test.want)
		}
	}
}

// TestFlowTimeout checks that a flow ends after some time without packets, but not if one has arrived in the meantime.
func TestFlowTimeout(t *testing.T) {
	flows := NewFlows[int, *net.UDPConn](1)
	var waits atomic.Int64 // how many times the table has started to wait for a packet
	flow, err := flows.Get(1, listen, func(f *udpFlow) error {
		waits.Add(1)
		_, err := f.Conn.Read(make([]byte, 1))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return waits.Load() == 1 })
	flow.lastUse.Add(-int64(time.Hour))
	flow.Continue()
	flow.Conn.SetReadDeadline(time.Now()) // makes the table look for the last packet
	waitFor(t, func() bool { return waits.Load() == 2 })

	const timeout = 50 * time.Millisecond
	start := time.Now()
	flow.use(timeout)
	flow.Conn.SetReadDeadline(time.Now())
	waitFor(t, hasEnded(flow))
	if passed := time.Since(start); passed < timeout {
		t.Errorf("The flow has already ended after %v.", passed)
	}
	flows.mu.Lock()
	defer flows.mu.Unlock()
	if len(flows.active) != 0 {
		t.Errorf("There are still %d flows.", len(flows.active))
	}
}

// TestFlowReplaced checks that the end of a flow does not affect a newer one with the same key.
func TestFlowReplaced(t *testing.T) {
	flows := NewFlows[int, *net.UDPConn](1)
	flows.limit = 1
	first := getFlow(t, flows, 1)
	getFlow(t, flows, 2)
	replacement := getFlow(t, flows, 1)
	flows.receive(1, first, func(*udpFlow) error { return net.ErrClosed }) // as if this call had taken longer
	if getFlow(t, flows, 1) != replacement || hasEnded(replacement)() {
		t.Error("The new flow has ended as well.")
	}
}

func TestFlowsClose(t *testing.T) {
	flows := NewFlows[int, *net.UDPConn](1)
	all := []*udpFlow{getFlow(t, flows, 1), getFlow(t, flows, 2)}
	flows.Close()
	for i, flow := range all {
		if !hasEnded(flow)() {
			t.Errorf("The flow %d has not ended.", i)
		}
	}
}

func TestFlowSend(t *testing.T) {
	unused, err := listen()
	if err != nil {
		t.Fatal(err)
	}
	unused.Close()
	ended := make(chan struct{})
	defer close(ended)
	flow, err := NewFlows[int, *net.UDPConn](1).Get(1, func() (*net.UDPConn, error) {
		return net.DialUDP("udp", nil, unused.LocalAddr().(*net.UDPAddr))
	}, func(*udpFlow) error {
		<-ended
		return net.ErrClosed
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		port    uint16
		timeout time.Duration
	}{{80, 5 * time.Minute}, {53, 20 * time.Second}, {54, 5 * time.Minute}} {
		before := time.Now()
		// Nobody listens at the port, so the socket has an error after each packet. It does not affect the next one.
		if err := flow.Send([]byte("data"), test.port, nil); err != nil {
			t.Errorf("port %d: got the error %v", test.port, err)
		}
		if end := flow.end(); end.Before(before.Add(test.timeout)) || end.After(time.Now().Add(test.timeout)) {
			t.Errorf("port %d: the flow ends after %v, want %v", test.port, end.Sub(before), test.timeout)
		}
	}
}

func TestFlowError(t *testing.T) {
	flows := NewFlows[int, *net.UDPConn](1)
	want := errors.New("no socket")
	if _, err := flows.Get(1, func() (*net.UDPConn, error) { return nil, want }, nil); err != want {
		t.Errorf("got the error %v", err)
	}
	if len(flows.active) != 0 {
		t.Error("There is a flow without a socket.")
	}
}
