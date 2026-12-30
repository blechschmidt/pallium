package integration

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	echoHelper   = "echo"
	answerHelper = "answer"
)

func init() {
	// This function of the test program sends something to its first client and ends at once, without waiting for anything.
	helpers[answerHelper] = func() error {
		listener, err := net.Listen("tcp4", os.Args[1])
		if err != nil {
			return err
		}
		fmt.Println("ready")
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		if _, err := conn.Write(make([]byte, lastTransfer)); err != nil {
			return err
		}
		return conn.Close()
	}
	// This function of the test program runs in a session. It returns to its clients what they send over TCP or UDP. A
	// connection begins with a line that contains the address of the client.
	helpers[echoHelper] = func() error {
		listener, err := net.Listen("tcp4", os.Args[1])
		if err != nil {
			return err
		}
		socket, err := net.ListenPacket("udp4", os.Args[1])
		if err != nil {
			return err
		}
		go func() {
			buffer := make([]byte, 1<<16)
			for {
				if size, client, err := socket.ReadFrom(buffer); err == nil {
					socket.WriteTo(buffer[:size], client)
				}
			}
		}()
		fmt.Println("ready")
		for {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			go func() {
				defer conn.Close()
				fmt.Fprintln(conn, conn.RemoteAddr().(*net.TCPAddr).IP)
				io.Copy(conn, conn)
			}()
		}
	}
}

// startEcho runs a session of the profile "forwarding" with an echo server on port 8000 of its loopback interface. The
// text contains further properties of the network.
func startEcho(t *testing.T, network string) *frontEnd {
	t.Helper()
	addProfile(t, "forwarding", fmt.Sprintf(`{"network": {%s}, "run": {"command": [%q, "127.0.0.1:8000"]}}`, network, testExecutable(t)))
	return runEcho(t, "run", "forwarding")
}

// runEcho runs pallium with arguments that start an echo server.
func runEcho(t *testing.T, args ...string) *frontEnd {
	t.Helper()
	return startHelper(t, echoHelper, args...)
}

// startHelper runs pallium with arguments that start a function of the test program, and waits until it is ready.
func startHelper(t *testing.T, helper string, args ...string) *frontEnd {
	t.Helper()
	f := startProcess(t, palliumCommand(args...), func(cmd *exec.Cmd) { cmd.Env = append(os.Environ(), helperEnv+"="+helper) })
	t.Cleanup(f.end)
	f.waitForText("ready\n")
	return f
}

// testExecutable returns the path of the test program.
func testExecutable(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// forwardings returns the property that makes the given ports of the session available.
func forwardings(ports ...string) string {
	return `"port_forwarding": {"local": ["` + strings.Join(ports, `", "`) + `"]}`
}

const (
	forwardTCP = "tcp://127.0.0.1:1337:127.0.0.1:8000"
	forwardUDP = "udp://127.0.0.1:1337:127.0.0.1:8000"
)

// TestPortForwarding makes ports of a session available on the host.
func TestPortForwarding(t *testing.T) {
	// expectTCP sends data through a connection to the echo server.
	expectTCP := func(t *testing.T, address string) {
		t.Helper()
		data := make([]byte, 3_000_000)
		rand.Read(data)
		got, err := exchange(address, data)
		if err != nil {
			t.Errorf("%s: %v", address, err)
		} else if want := append([]byte("127.0.0.1\n"), data...); !bytes.Equal(got, want) {
			t.Errorf("%s: the answer has %d bytes and starts with %q, want %d other ones", address, len(got), got[:min(len(got), 20)], len(want))
		}
	}

	// The test of the Python version: The session starts first, and then a server that accepts one connection.
	t.Run("tcp", func(t *testing.T) {
		addProfile(t, "forwarding", `{"network": {`+forwardings(forwardTCP)+`}, "run": {"command": ["sh", "-c", "echo ready; exec sleep infinity"]}}`)
		startWaiting(t, "forwarding")
		path := filepath.Join(t.TempDir(), "received")
		server := startPallium(t, "exec", "forwarding", "sh", "-c", `exec nc -l -p 8000 > "$0"`, path)
		server.whileRunning(func() error {
			_, err := exchange("127.0.0.1:1337", []byte("hello world\n"))
			return err
		})
		if status := server.wait(); status != 0 || server.text() != "" {
			t.Errorf("the server has ended with the status %d and the output %q", status, server.text())
		}
		checkFile(t, path, "hello world\n")
	})

	t.Run("udp", func(t *testing.T) {
		startEcho(t, forwardings(forwardUDP))
		for _, size := range []int{0, 1, 1473, 65507} {
			thisMachine.expectEcho(t, "127.0.0.1", 1337, size)
		}
	})

	// The numbers of the ports have nothing to do with each other: the loopback interfaces of the host and of the session are
	// different ones.
	t.Run("loopback_guest", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:8000")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				t.Error("a connection has reached the host instead of the session")
				conn.Close()
			}
		}()
		startEcho(t, forwardings(forwardTCP, "tcp://127.0.0.1:1338:127.0.0.1:8000"))
		expectTCP(t, "127.0.0.1:1337")
		expectTCP(t, "127.0.0.1:1338")
	})

	modes := map[string]string{"default": "", "two_hops": `"chain": [{"type": "dummy"}, {"type": "dummy"}], `}
	for _, backend := range slirpBackends {
		modes[backend.name] = `"force_slirp": true, "slirp_backend": "` + backend.name + `", `
	}
	t.Run("modes", func(t *testing.T) {
		for name, properties := range modes {
			t.Run(name, func(t *testing.T) {
				startEcho(t, properties+forwardings(forwardTCP, forwardUDP))
				expectTCP(t, "127.0.0.1:1337")
				thisMachine.expectEcho(t, "127.0.0.1", 1337, 1000)
			})
		}
	})

	t.Run("all_addresses", func(t *testing.T) {
		startEcho(t, forwardings("tcp://0.0.0.0:1337:127.0.0.1:8000", "udp://0.0.0.0:1337:127.0.0.1:8000"))
		for _, address := range []string{"127.0.0.1", "127.0.0.2"} {
			expectTCP(t, address+":1337")
			// The client only accepts answers from the address to which it has sent its datagram.
			thisMachine.expectEcho(t, address, 1337, 1000)
		}
	})

	t.Run("without_server", func(t *testing.T) {
		f := startEcho(t, forwardings("tcp://127.0.0.1:1337:127.0.0.1:8001", "udp://127.0.0.1:1337:127.0.0.1:8001"))
		if _, err := exchange("127.0.0.1:1337", nil); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("got the error %v, want a reset of the connection", err)
		}
		conn := thisMachine.dialUDP(t, "127.0.0.1", 1337)
		if _, err := conn.Write([]byte("lost")); err != nil {
			t.Error(err)
		}
		// As soon as there is a server, the same socket can use it.
		runEcho(t, "exec", "forwarding", testExecutable(t), "127.0.0.1:8001")
		expectAnswer(t, conn, []byte("received"))
		expectTCP(t, "127.0.0.1:1337")
		if text := f.text(); text != "ready\n" {
			t.Errorf("the session has written %q", text)
		}
	})

	t.Run("end", func(t *testing.T) {
		check := newSessionCheck(t)
		for range 2 {
			f := startEcho(t, forwardings(forwardTCP, forwardUDP))
			conn, err := net.Dial("tcp4", "127.0.0.1:1337")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := io.ReadFull(conn, make([]byte, len("127.0.0.1\n"))); err != nil {
				t.Error(err)
			}
			begin := time.Now()
			f.end()
			if duration := time.Since(begin); duration > 5*time.Second {
				t.Errorf("the end of the session has taken %v", duration)
			}
			// It depends on the time whether the server or the session closes the connection first.
			conn.SetReadDeadline(time.Now().Add(connectTimeout))
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF && !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("got the error %v after the end of the session, want the end of the connection", err)
			}
			if _, err := exchange("127.0.0.1:1337", nil); !errors.Is(err, syscall.ECONNREFUSED) {
				t.Errorf("got the error %v after the end of the session, want that nobody uses the port", err)
			}
			check.nothingRemains()
		}
	})

	// The last answer arrives even if the session ends together with the server.
	t.Run("last_answer", func(t *testing.T) {
		for name, properties := range modes {
			t.Run(name, func(t *testing.T) {
				f := startHelper(t, answerHelper, "exec", `{"network": {`+properties+forwardings(forwardTCP)+`}}`, testExecutable(t), "127.0.0.1:8000")
				conn, err := net.DialTimeout("tcp4", "127.0.0.1:1337", connectTimeout)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if size, err := readSlowly(conn.(*net.TCPConn)); size != lastTransfer || err != nil {
					t.Errorf("the client has got %d of %d bytes and the error %v", size, lastTransfer, err)
				}
				if status := f.wait(); status != 0 || f.text() != "ready\n" {
					t.Errorf("the session has ended with the status %d and the output %q", status, f.text())
				}
			})
		}
	})

	t.Run("errors", func(t *testing.T) {
		check := newSessionCheck(t)
		type test struct{ forwarding, want string }
		tests := []test{{"tcp://192.0.2.1:1337:127.0.0.1:8000", "listen tcp4 192.0.2.1:1337: bind: cannot assign requested address"}}
		if !privileged() {
			tests = append(tests, test{"udp://127.0.0.1:53:127.0.0.1:8000", "listen udp4 127.0.0.1:53: bind: permission denied"})
		}
		for _, test := range tests {
			// The first port must become available again.
			network := `{"network": {` + forwardings(forwardTCP, test.forwarding) + `}}`
			pallium(t, "exec", network, "true").expect(t, 1, "", "Error: cannot forward the port "+test.forwarding+": "+test.want+"\n")
			check.nothingRemains()
		}

		startEcho(t, forwardings(forwardTCP))
		pallium(t, "exec", "--one-shot", "forwarding", "true").expect(t, 1, "",
			"Error: cannot forward the port "+forwardTCP+": listen tcp4 127.0.0.1:1337: bind: address already in use\n")
		expectTCP(t, "127.0.0.1:1337") // The first session continues.
	})
}

// TestSilentClients checks that answers for clients that do not exist any more do not delay those for others. The kernel
// looks for each of these clients for three seconds, and keeps the packets in the buffer of the socket until then.
func TestSilentClients(t *testing.T) {
	c := newPalliumClient(t)
	other := uplink(t, c.host, "eth1", 5000, network4, network6)
	profile := `{"network": {` + forwardings("udp://0.0.0.0:1337:127.0.0.1:8000") + `}}`
	f := startProcess(t, c.command("exec", profile, testExecutable(t), "127.0.0.1:8000"), func(cmd *exec.Cmd) {
		cmd.Env = append(cmd.Environ(), helperEnv+"="+echoHelper)
	})
	t.Cleanup(f.end)
	f.waitForText("ready\n")
	server := &net.UDPAddr{IP: net.ParseIP(second4), Port: 1337}

	// This makes it possible to send packets from addresses that do not belong to anybody.
	config := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var optionErr error
		err := conn.Control(func(fd uintptr) {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
		})
		return errors.Join(err, optionErr)
	}}
	for number := 50; number < 250; number++ {
		var conn net.PacketConn
		err := other.Do(func() (err error) {
			conn, err = config.ListenPacket(t.Context(), "udp4", fmt.Sprint(network4, number, ":5000"))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		for range 3 { // The buffer has space for about 15 of them.
			if _, err := conn.WriteTo(make([]byte, 8000), server); err != nil {
				t.Fatal(err)
			}
		}
		conn.Close()
		time.Sleep(3 * time.Millisecond)
	}

	conn := other.dialUDP(t, second4, 1337)
	begin := time.Now()
	for answer := make([]byte, 100); ; {
		if _, err := conn.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := conn.Read(answer); err == nil {
			break
		} else if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(begin) > waitTime {
			t.Fatal(err)
		}
	}
	if duration := time.Since(begin); duration > 6*time.Second {
		t.Errorf("the first answer has arrived after %v", duration)
	}
}

// exchange opens a connection, sends data, and returns the complete answer.
func exchange(address string, data []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", address, connectTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(connectTimeout))
	sent := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		sent <- errors.Join(err, conn.(*net.TCPConn).CloseWrite())
	}()
	answer, err := io.ReadAll(conn)
	if err != nil {
		return nil, err
	}
	return slices.Clip(answer), <-sent
}
