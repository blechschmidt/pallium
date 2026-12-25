package integration

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/network"
)

// lastTransfer is what a program sends immediately before its end. The function readSlowly needs about a second for it.
const lastTransfer = 3_000_000

// TestSessionEnd checks that the network of a session outlives its programs. If a program ends directly after it has sent
// something, it relies on the system to deliver everything. Without pallium, the kernel does this in the background.
func TestSessionEnd(t *testing.T) {
	root := newPalliumClient(t)
	tester := root.asTester(t)
	server := uplink(t, root.host, "eth1", 5000, network4, network6)
	modes := []struct {
		name, network string
		client        palliumClient
	}{
		{"root", "{}", root},
		{"root_two_hops", `{"chain": [{"type": "dummy"}, {"type": "dummy"}]}`, root},
		{"embedded_two_hops", `{"chain": [{"type": "dummy"}, {"type": "dummy"}]}`, tester},
	}
	for _, backend := range slirpBackends {
		modes = append(modes, struct {
			name, network string
			client        palliumClient
		}{backend.name, `{"slirp_backend": "` + backend.name + `"}`, tester})
	}
	check := root.newSessionCheck(t)
	root.expectRestored(t)
	t.Run("complete", func(t *testing.T) {
		for i, mode := range modes {
			t.Run(mode.name, func(t *testing.T) {
				t.Parallel()
				testLastData(t, mode.client, mode.network, server, uint16(9000+2*i))
			})
		}
	})
	t.Run("stalled", func(t *testing.T) {
		for i, mode := range modes {
			t.Run(mode.name, func(t *testing.T) {
				t.Parallel()
				testStalledServer(t, mode.client, mode.network, server, uint16(9100+i), strings.HasPrefix(mode.name, "embedded"))
			})
		}
	})
	check.nothingRemains()
}

// listenTCP returns a listener on the interface eth0 of the host.
func (h host) listenTCP(t *testing.T, port uint16) *net.TCPListener {
	t.Helper()
	listener, err := network.End{Space: h, Name: "eth0"}.ListenTCP(netip.AddrPortFrom(netip.IPv4Unspecified(), port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	listener.SetDeadline(time.Now().Add(waitTime))
	return listener
}

// testLastData runs two programs that send something at the end of their session. The first one is the command of the
// user. The second one runs in the background and gets a signal.
func testLastData(t *testing.T, c palliumClient, network string, server host, port uint16) {
	upload, goodbye := server.listenTCP(t, port), server.listenTCP(t, port+1)
	type result struct {
		size int
		err  error
	}
	uploaded, received := make(chan result, 1), make(chan string, 1)
	go func() {
		conn, err := upload.AcceptTCP()
		if err != nil {
			uploaded <- result{0, err}
			return
		}
		defer conn.Close()
		size, err := readSlowly(conn)
		uploaded <- result{size, err}
	}()
	go func() {
		conn, err := goodbye.AcceptTCP()
		if err != nil {
			received <- err.Error()
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(connectTimeout))
		text, err := io.ReadAll(conn)
		received <- fmt.Sprint(string(text), err)
	}()
	script := fmt.Sprintf(`
		read < <(trap "echo goodbye > /dev/tcp/%[1]s/%[2]d; exit" TERM; echo ready; exec > /dev/null; while :; do sleep 0.1; done)
		head -c %[3]d /dev/zero > /dev/tcp/%[1]s/%[4]d`, echo4, port+1, lastTransfer, port)
	c.pallium(t, "exec", `{"network": `+network+`}`, "bash", "-ec", script).expect(t, 0, "", "")
	if got := <-uploaded; got.size != lastTransfer || got.err != nil {
		t.Errorf("the server has got %d of %d bytes and the error %v", got.size, lastTransfer, got.err)
	}
	if got := <-received; got != "goodbye\n<nil>" {
		t.Errorf("the server has got %q from the program that has been ended", got)
	}
}

// readSlowly returns the length of a stream, and nil after its regular end. The sender has to keep most of the data.
func readSlowly(conn *net.TCPConn) (int, error) {
	conn.SetReadBuffer(64 << 10)
	size := 0
	for buffer := make([]byte, 64<<10); ; time.Sleep(20 * time.Millisecond) {
		conn.SetReadDeadline(time.Now().Add(connectTimeout))
		n, err := conn.Read(buffer)
		size += n
		if err == io.EOF {
			return size, nil
		}
		if err != nil {
			return size, err
		}
	}
}

// testStalledServer ends a session while a server does not receive what a program has sent. This must neither delay the
// end for a long time, nor look as if the server had got everything.
func testStalledServer(t *testing.T, c palliumClient, network string, server host, port uint16, embedded bool) {
	c.logLevel = "WARNING"
	listener := server.listenTCP(t, port)
	accepted := make(chan *net.TCPConn, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			t.Error(err)
		}
		accepted <- conn
	}()
	script := fmt.Sprintf(`head -c 100000000 /dev/zero > /dev/tcp/%s/%d & sleep 1; date +%%s.%%N`, echo4, port)
	got := c.pallium(t, "exec", `{"network": `+network+`}`, "bash", "-ec", script)
	var begin float64
	fmt.Sscan(got.stdout, &begin)
	if duration := time.Since(time.UnixMicro(int64(begin * 1e6))); duration > 10*time.Second {
		t.Errorf("the end of the session has taken %v", duration)
	}
	if got.status != 0 || !strings.Contains(got.stderr, "have not received everything that the programs have sent") {
		t.Errorf("got %+v, want a warning", got)
	}
	conn := <-accepted
	if conn == nil {
		return
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Second)) // Without the network of the session, nothing more arrives.
	size, err := io.Copy(io.Discard, conn)
	if err == nil || embedded && !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("the server has got %d bytes and the error %v", size, err)
	}
}
