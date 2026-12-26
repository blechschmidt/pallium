package integration

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/network"
)

const (
	// lastTransfer is what a program sends immediately before its end. The function readSlowly needs about a second for it.
	lastTransfer = 3_000_000

	// The following functions of the test program send something and end at once, without waiting for anything.
	multipathHelper = "multipath" // sends lastTransfer with Multipath TCP
	uploadHelper    = "upload"    // sends as much as possible to a server
	downloadHelper  = "download"  // sends as much as possible to a client
)

func init() {
	helpers[multipathHelper] = func() error {
		var dialer net.Dialer
		dialer.SetMultipathTCP(true)
		conn, err := dialer.Dial("tcp4", os.Args[1])
		if err != nil {
			return err
		}
		socket, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			return err
		}
		protocol := 0
		socket.Control(func(fd uintptr) { protocol, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL) })
		if err != nil || protocol != unix.IPPROTO_MPTCP {
			return fmt.Errorf("the socket has the protocol %d (%v)", protocol, err)
		}
		_, err = conn.Write(make([]byte, lastTransfer))
		return err
	}
	helpers[uploadHelper] = func() error {
		conn, err := net.Dial("tcp4", os.Args[1])
		if err != nil {
			return err
		}
		return sendUntilFull(conn)
	}
	helpers[downloadHelper] = func() error {
		listener, err := net.Listen("tcp4", os.Args[1])
		if err != nil {
			return err
		}
		fmt.Println("ready")
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		return sendUntilFull(conn)
	}
}

// sendUntilFull sends data until all buffers on the way to the receiver are full, and prints its size.
func sendUntilFull(conn net.Conn) error {
	size := 0
	for data := make([]byte, 64<<10); ; {
		conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := conn.Write(data)
		size += n
		switch {
		case err != nil && !errors.Is(err, os.ErrDeadlineExceeded):
			return err
		case n == 0:
			fmt.Println(size)
			return nil
		}
	}
}

// sessionMode is a way to connect a session with the network.
type sessionMode struct {
	name       string
	properties string // of the network
	client     palliumClient
}

// profile returns a profile for the mode. The network can have further properties.
func (m sessionMode) profile(properties ...string) string {
	properties = slices.DeleteFunc(append(properties, m.properties), func(s string) bool { return s == "" })
	return `{"network": {` + strings.Join(properties, ", ") + `}}`
}

// run runs a command in a new session, which must not write anything itself.
func (m sessionMode) run(t *testing.T, profile string, command ...string) {
	t.Helper()
	m.client.logLevel = "WARNING"
	m.client.pallium(t, append([]string{"exec", profile}, command...)...).expect(t, 0, "", "")
}

// start starts a function of the test program in a new session.
func (m sessionMode) start(t *testing.T, profile, helper, argument string) *frontEnd {
	t.Helper()
	m.client.logLevel = "WARNING"
	f := startProcess(t, m.client.command("exec", profile, testExecutable(t), argument), func(cmd *exec.Cmd) {
		cmd.Env = append(cmd.Environ(), helperEnv+"="+helper)
	})
	t.Cleanup(f.end)
	return f
}

// TestSessionEnd checks that the network of a session outlives its programs. If a program ends directly after it has sent
// something, it relies on the system to deliver everything. Without pallium, the kernel does this in the background.
func TestSessionEnd(t *testing.T) {
	root := newPalliumClient(t)
	tester := root.asTester(t)
	server := uplink(t, root.host, "eth1", 5000, network4, network6)
	const twoHops = `"chain": [{"type": "dummy"}, {"type": "dummy"}]`
	kernel := []sessionMode{{"root", "", root}, {"root_two_hops", twoHops, root}}
	embedded := []sessionMode{{"embedded", "", tester}, {"embedded_two_hops", twoHops, tester}}
	stacks := slices.Clone(embedded)
	for _, backend := range slirpBackends {
		if backend.name != "embedded" {
			stacks = append(stacks, sessionMode{backend.name, `"slirp_backend": "` + backend.name + `"`, tester})
		}
	}
	all := slices.Concat(kernel, stacks)
	check := root.newSessionCheck(t)
	root.expectRestored(t)
	port := uint16(9000)
	// run runs a test in several modes at the same time. Each of them can use the given port and the next one.
	run := func(name string, modes []sessionMode, test func(*testing.T, sessionMode, uint16)) {
		t.Run(name, func(t *testing.T) {
			for _, mode := range modes {
				own := port
				port += 2
				t.Run(mode.name, func(t *testing.T) {
					t.Parallel()
					test(t, mode, own)
				})
			}
		})
	}
	setBuffer := func(sizes string) { root.shell(t, "sysctl -qw net.ipv4.tcp_wmem='"+sizes+"'") }
	defer setBuffer(root.shell(t, "sysctl -n net.ipv4.tcp_wmem"))

	// The kernel of the host keeps only little data, so that a network stack in user space has to keep most of it.
	setBuffer("4096 16384 65536")
	run("complete", all, func(t *testing.T, mode sessionMode, port uint16) { testLastData(t, mode, server, echo4, port) })
	run("stalled", all, func(t *testing.T, mode sessionMode, port uint16) {
		testStalledServer(t, mode, server, port, 100_000_000, "Other computers")
	})
	run("stalled_behind_stack", stacks, func(t *testing.T, mode sessionMode, port uint16) {
		// The kernel of the server and that of the host take less than this, and the stack takes the rest.
		testStalledServer(t, mode, server, port, 300_000, "Servers")
	})
	run("multipath", kernel, func(t *testing.T, mode sessionMode, port uint16) { testLastMultipathData(t, mode, server, port) })
	run("bridge", kernel, testLastDataForHost)

	// The server does not get the first packet of a connection, so that its kernel accepts it only after a second.
	server.shell(t, fmt.Sprintf(`nft 'table inet late {
		set seen { type ipv4_addr . inet_service . inet_service; flags dynamic; }
		chain input {
			type filter hook input priority 0;
			tcp dport >= %d tcp flags & (syn | ack) == syn ip saddr . tcp sport . tcp dport != @seen add @seen { ip saddr . tcp sport . tcp dport } drop
		}
	}'`, port))
	run("late", all, func(t *testing.T, mode sessionMode, port uint16) { testLateServer(t, mode, server, echo4, port) })
	server.shell(t, "nft delete table inet late")

	// The kernel of the host keeps so much data that it does not take any more while the receiver makes little progress.
	setBuffer("4096 2000000 2000000")
	run("pauses", embedded, func(t *testing.T, mode sessionMode, port uint16) { testPausingServer(t, mode, server, port) })
	run("pauses_of_client", []sessionMode{kernel[0], embedded[0]}, testPausingClient)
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

// listenWith returns a listener on all interfaces of the host. The function can set options of its connections.
func (h host) listenWith(t *testing.T, port uint16, control func(network, address string, conn syscall.RawConn) error) *net.TCPListener {
	t.Helper()
	config := net.ListenConfig{Control: control}
	var listener net.Listener
	err := h.Do(func() (err error) {
		listener, err = config.Listen(t.Context(), "tcp4", fmt.Sprint("0.0.0.0:", port))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(waitTime))
	return listener.(*net.TCPListener)
}

// serveOnce accepts a connection and calls the function with it. The channel gets the result as text.
func serveOnce[Result any](listener *net.TCPListener, receive func(*net.TCPConn) (Result, error)) <-chan string {
	results := make(chan string, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			results <- err.Error()
			return
		}
		defer conn.Close()
		result, err := receive(conn)
		results <- fmt.Sprintf("%v (%v)", result, err)
	}()
	return results
}

// expectReceived checks a result of serveOnce. The receiver must have got everything up to the regular end.
func expectReceived(t *testing.T, results <-chan string, want any) {
	t.Helper()
	if got, want := <-results, fmt.Sprintf("%v (<nil>)", want); got != want {
		t.Errorf("the receiver has got %q, want %q", got, want)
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

func readText(conn *net.TCPConn) (string, error) {
	conn.SetReadDeadline(time.Now().Add(connectTimeout))
	text, err := io.ReadAll(conn)
	return string(text), err
}

// testLastData runs two programs that send something at the end of their session. The first one is the command of the
// user. The second one runs in the background and gets a signal.
func testLastData(t *testing.T, mode sessionMode, server host, address string, port uint16) {
	uploaded := serveOnce(server.listenTCP(t, port), readSlowly)
	goodbye := serveOnce(server.listenTCP(t, port+1), readText)
	mode.run(t, mode.profile(), "bash", "-ec", fmt.Sprintf(`
		read < <(trap "echo goodbye > /dev/tcp/%[1]s/%[2]d; exit" TERM; echo ready; exec > /dev/null; while :; do sleep 0.1; done)
		head -c %[3]d /dev/zero > /dev/tcp/%[1]s/%[4]d`, address, port+1, lastTransfer, port))
	expectReceived(t, uploaded, lastTransfer)
	expectReceived(t, goodbye, "goodbye\n")
}

// testLastMultipathData does the same for a program that uses Multipath TCP, although the server does not support it.
func testLastMultipathData(t *testing.T, mode sessionMode, server host, port uint16) {
	uploaded := serveOnce(server.listenTCP(t, port), readSlowly)
	session := mode.start(t, mode.profile(), multipathHelper, fmt.Sprint(echo4, ":", port))
	if status := session.wait(); status != 0 || session.text() != "" {
		t.Errorf("got the status %d and the output %q", status, session.text())
	}
	expectReceived(t, uploaded, lastTransfer)
}

// testLastDataForHost does the same for a server on the host, which the program reaches over a bridge.
func testLastDataForHost(t *testing.T, mode sessionMode, port uint16) {
	uploaded := serveOnce(mode.client.listenWith(t, port, nil), readSlowly)
	mode.run(t, mode.profile(`"bridge": {}`), "bash", "-ec", fmt.Sprintf(`
		own=$(ip -4 -oneline address show bridge | tr -s ' ' | cut -d ' ' -f 4 | cut -d / -f 1)
		head -c %d /dev/zero > "/dev/tcp/${own%%.*}.$((${own##*.} + 1))/%d"`, lastTransfer, port))
	expectReceived(t, uploaded, lastTransfer)
}

// testLateServer ends a session before the server has accepted the connection of a program. Some network stacks accept it
// themselves, so that the program can send something and end although the connection to the server does not exist yet.
func testLateServer(t *testing.T, mode sessionMode, server host, address string, port uint16) {
	received := serveOnce(server.listenTCP(t, port), readText)
	mode.run(t, mode.profile(), "bash", "-ec", fmt.Sprintf("echo late > /dev/tcp/%s/%d", address, port))
	expectReceived(t, received, "late\n")
}

// readWithPauses returns the same as readSlowly. The receiver makes progress all the time, because each pause is shorter
// than the time that pallium waits for it. All pauses together are much longer, but the receiver takes so little until the
// last one that a relay before it does not take any more.
func readWithPauses(conn *net.TCPConn) (int, error) {
	const pause, part = 1400 * time.Millisecond, 150_000 // more than the buffer of the receiver contains
	conn.SetReadDeadline(time.Now().Add(connectTimeout))
	size := 0
	for range 3 {
		time.Sleep(pause)
		n, err := io.CopyN(io.Discard, conn, part)
		size += int(n)
		if err != nil {
			return size, err
		}
	}
	time.Sleep(pause)
	n, err := io.Copy(io.Discard, conn)
	return size + int(n), err
}

// withSmallBuffer sets options of a socket for readWithPauses. If the packets were as large as the interface permits, the
// kernel would only confirm large parts.
func withSmallBuffer(_, _ string, conn syscall.RawConn) error {
	var optionErr error
	err := conn.Control(func(fd uintptr) {
		optionErr = errors.Join(
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 64<<10),
			unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1400),
		)
	})
	return errors.Join(err, optionErr)
}

// testPausingServer checks that pallium notices the progress of a server, although the network stack does not take
// anything from the session in the meantime.
func testPausingServer(t *testing.T, mode sessionMode, server host, port uint16) {
	uploaded := serveOnce(server.listenWith(t, port, withSmallBuffer), readWithPauses)
	session := mode.start(t, mode.profile(), uploadHelper, fmt.Sprint(echo4, ":", port))
	if status := session.wait(); status != 0 {
		t.Errorf("got the status %d", status)
	}
	expectReceived(t, uploaded, strings.TrimSpace(session.text()))
}

// testPausingClient does the same for a client that uses a port of the session. In this case, the supervisor passes the
// data on.
func testPausingClient(t *testing.T, mode sessionMode, port uint16) {
	forwarding := forwardings(fmt.Sprintf("tcp://127.0.0.1:%d:127.0.0.1:8000", port))
	session := mode.start(t, mode.profile(forwarding), downloadHelper, "127.0.0.1:8000")
	session.waitForText("ready\n")
	dialer := net.Dialer{Control: withSmallBuffer, Timeout: connectTimeout}
	var conn net.Conn
	err := mode.client.Do(func() (err error) {
		conn, err = dialer.Dial("tcp4", fmt.Sprint("127.0.0.1:", port))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	size, err := readWithPauses(conn.(*net.TCPConn))
	if err != nil {
		t.Error(err)
	}
	if status, want := session.wait(), fmt.Sprintf("ready\n%d\n", size); status != 0 || session.text() != want {
		t.Errorf("got the status %d and the output %q, want %q", status, session.text(), want)
	}
}

// testStalledServer ends a session while a server does not receive the given amount of data that a program has sent. This
// must neither delay the end for a long time, nor look as if the server had got everything. The warning must mention who
// has not received something.
func testStalledServer(t *testing.T, mode sessionMode, server host, port uint16, size int, receivers string) {
	c := mode.client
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
	script := fmt.Sprintf(`head -c %d /dev/zero > /dev/tcp/%s/%d & sleep 1; date +%%s.%%N`, size, echo4, port)
	got := c.pallium(t, "exec", mode.profile(), "bash", "-ec", script)
	var begin float64
	fmt.Sscan(got.stdout, &begin)
	if duration := time.Since(time.UnixMicro(int64(begin * 1e6))); duration > 10*time.Second {
		t.Errorf("the end of the session has taken %v", duration)
	}
	warning := receivers + " have not received everything that the programs have sent."
	if got.status != 0 || !strings.Contains(got.stderr, warning) {
		t.Errorf("got %+v, want the warning %q", got, warning)
	}
	conn := <-accepted
	if conn == nil {
		return
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Second)) // Without the network of the session, nothing more arrives.
	received, err := io.Copy(io.Discard, conn)
	if isEmbedded := strings.HasPrefix(mode.name, "embedded"); err == nil || isEmbedded && !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("the server has got %d bytes and the error %v", received, err)
	}
}
