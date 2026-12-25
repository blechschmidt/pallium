package relay

import (
	"errors"
	"net"
	"testing"
	"time"
)

const testTimeout = 10 * time.Second

func listen() (*net.UDPConn, error) {
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

// getFlow returns the flow with the key. Its packets are ignored.
func getFlow(t *testing.T, flows *Flows[int], key int) *Flow {
	t.Helper()
	flow, err := flows.Get(key, listen, func(f *Flow) error {
		_, err := f.Conn.Read(make([]byte, 1))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return flow
}

// hasEnded says whether a flow has closed its socket.
func (f *Flow) hasEnded() bool { return errors.Is(f.Conn.SetWriteDeadline(time.Now()), net.ErrClosed) }

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(testTimeout); !condition(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("This takes too long.")
		}
	}
}

func TestFlowLimit(t *testing.T) {
	flows := NewFlows[int]()
	flows.limit = 2
	first, second := getFlow(t, flows, 1), getFlow(t, flows, 2)
	first.Continue()
	if getFlow(t, flows, 1) != first || getFlow(t, flows, 2) != second {
		t.Error("The flows do not remain the same.")
	}
	third := getFlow(t, flows, 3)
	waitFor(t, second.hasEnded)
	if getFlow(t, flows, 1) != first || getFlow(t, flows, 3) != third {
		t.Error("Another flow than the oldest one has ended.")
	}
	if len(flows.active) != 2 {
		t.Errorf("There are %d flows.", len(flows.active))
	}
}

func TestFlowTimeout(t *testing.T) {
	const timeout = 100 * time.Millisecond
	flows := NewFlows[int]()
	unused, used := getFlow(t, flows, 1), getFlow(t, flows, 2)
	for _, flow := range []*Flow{unused, used} {
		flow.use(timeout)
		flow.Conn.SetReadDeadline(time.Now()) // makes the table notice the timeout
	}
	for start := time.Now(); time.Since(start) < 3*timeout; time.Sleep(timeout / 50) {
		used.Continue()
	}
	if !unused.hasEnded() || getFlow(t, flows, 2) != used {
		t.Error("The wrong flow has ended.")
	}
	waitFor(t, used.hasEnded)
	flows.mu.Lock()
	defer flows.mu.Unlock()
	if len(flows.active) != 0 {
		t.Errorf("There are still %d flows.", len(flows.active))
	}
}

// TestFlowReplaced checks that the end of a flow does not affect a newer one with the same key.
func TestFlowReplaced(t *testing.T) {
	flows := NewFlows[int]()
	flows.limit = 1
	first := getFlow(t, flows, 1)
	getFlow(t, flows, 2)
	replacement := getFlow(t, flows, 1)
	flows.receive(1, first, func(*Flow) error { return net.ErrClosed }) // as if this call had taken longer
	if getFlow(t, flows, 1) != replacement || replacement.hasEnded() {
		t.Error("The new flow has ended as well.")
	}
}

func TestFlowsClose(t *testing.T) {
	flows := NewFlows[int]()
	all := []*Flow{getFlow(t, flows, 1), getFlow(t, flows, 2)}
	flows.Close()
	for i, flow := range all {
		if !flow.hasEnded() {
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
	flow, err := NewFlows[int]().Get(1, func() (*net.UDPConn, error) {
		return net.DialUDP("udp", nil, unused.LocalAddr().(*net.UDPAddr))
	}, func(*Flow) error {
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
	flows := NewFlows[int]()
	want := errors.New("no socket")
	if _, err := flows.Get(1, func() (*net.UDPConn, error) { return nil, want }, nil); err != want {
		t.Errorf("got the error %v", err)
	}
	if len(flows.active) != 0 {
		t.Error("There is a flow without a socket.")
	}
}
