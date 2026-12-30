package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// startProcess starts a stack in a process of its own, and returns the other end of its device.
func startProcess(t *testing.T, ctx context.Context, config Config) (*Process, *os.File, *sysutil.Cleanup, error) {
	t.Helper()
	inner, outer := newDevices(t)
	cleanup := &sysutil.Cleanup{}
	t.Cleanup(func() { cleanup.Run() })
	process, err := Start(ctx, outer, config, Options{Launch: launch}, cleanup)
	outer.Close() // The process has a reference of its own.
	return process, inner, cleanup, err
}

// launch starts the process with the settings of the race detector. Without them, it waits for a second before it ends.
func launch(cmd *exec.Cmd) (*sysutil.Process, error) {
	if settings, isSet := os.LookupEnv("GORACE"); isSet {
		cmd.Env = append(cmd.Env, "GORACE="+settings)
	}
	return sysutil.Start(cmd)
}

func TestProcess(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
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
			io.WriteString(conn, "hello")
			conn.Close()
		}
	}()
	config := newConfig(listener.Addr().(*net.TCPAddr).AddrPort())
	expectEnd := func(t *testing.T, process *Process, want string) {
		t.Helper()
		select {
		case <-process.Done():
		case <-time.After(testTimeout):
			t.Fatal("The process does not end.")
		}
		if err := process.Wait(); err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %q", err, want)
		}
	}

	t.Run("end of the device", func(t *testing.T) {
		process, device, _, err := startProcess(t, t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dialTCP(t, newProgramsAt(t, device), versions[0].server())
		if err != nil {
			t.Fatal(err)
		}
		if answer, err := io.ReadAll(conn); err != nil || string(answer) != "hello" {
			t.Errorf("The server has answered %q: %v", answer, err)
		}
		conn.Close()
		device.Close()
		expectEnd(t, process, "the network interface of the user-mode network stack does not exist any more")
	})
	t.Run("cleanup", func(t *testing.T) {
		// The context applies only to the start.
		ctx, cancel := context.WithCancel(t.Context())
		process, _, cleanup, err := startProcess(t, ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		select {
		case <-process.Done():
			t.Error("The process has ended:", process.Wait())
		case <-time.After(300 * time.Millisecond):
		}
		start := time.Now()
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
		if needed := time.Since(start); needed > time.Second {
			t.Errorf("The end has taken %v, although there was nothing to wait for.", needed)
		}
		expectEnd(t, process, "the user-mode network stack has ended")
	})
	t.Run("missing interface", func(t *testing.T) {
		config := config
		config.Interface = "missing0"
		const want = "cannot start the user-mode network stack: cannot use the network interface missing0: no such device"
		if _, _, _, err := startProcess(t, t.Context(), config); err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %q", err, want)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		t.Setenv("TZ", "UTC")
		ctx, cancel := context.WithCancelCause(t.Context())
		reason := errors.New("the reason")
		time.AfterFunc(100*time.Millisecond, func() { cancel(reason) })
		_, device := newDevices(t)
		cleanup := &sysutil.Cleanup{}
		defer cleanup.Run()
		_, err := Start(ctx, device, config, Options{Launch: func(cmd *exec.Cmd) (*sysutil.Process, error) {
			if !slices.Equal(cmd.Env, []string{"TZ=UTC"}) { // The other variables of the user can contain secrets.
				t.Errorf("The process gets the environment %q.", cmd.Env)
			}
			cmd.Env = append(cmd.Env, hangVariable+"=1")
			return sysutil.Start(cmd)
		}}, cleanup)
		if !errors.Is(err, reason) {
			t.Errorf("got the error %v, want %v", err, reason)
		}
	})
	t.Run("cancelled before the answer", func(t *testing.T) {
		output, file, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer output.Close()
		defer func(original *os.File) { os.Stderr = original }(os.Stderr)
		os.Stderr = file
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, _, _, err = startProcess(t, ctx, config)
		file.Close()
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got the error %v", err)
		}
		// The process ends by itself, because nobody waits for its answer. This is not an error.
		output.SetReadDeadline(time.Now().Add(testTimeout))
		if message, err := io.ReadAll(output); err != nil || len(message) != 0 {
			t.Errorf("The process has written %q (%v).", message, err)
		}
	})
}

// TestProcessUpload checks what a server gets if the stack ends while it still has data of a program.
func TestProcessUpload(t *testing.T) {
	stop := func(_ *Process, _ *os.File, cleanup *sysutil.Cleanup) { cleanup.Run() }
	for _, test := range []struct {
		name string
		// ended says whether the stack has received the end of the stream.
		ended bool
		end   func(process *Process, device *os.File, cleanup *sysutil.Cleanup)
		// complete says whether the server has to get everything.
		complete bool
	}{
		{"ended", true, stop, true},
		{"not ended", false, stop, false},
		{"without device", true, func(_ *Process, device *os.File, _ *sysutil.Cleanup) { device.Close() }, true},
		{"not ended without device", false, func(_ *Process, device *os.File, _ *sysutil.Cleanup) { device.Close() }, false},
		{"killed", true, func(process *Process, _ *os.File, _ *sysutil.Cleanup) { process.process.Stop(0) }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			listener := listenSlowly(t)
			process, device, cleanup, err := startProcess(t, t.Context(), newConfig(listener.Addr().(*net.TCPAddr).AddrPort()))
			if err != nil {
				t.Fatal(err)
			}
			programs := newProgramsAt(t, device)
			small := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 64 << 10} // The stack keeps the rest.
			if err := programs.SetTransportProtocolOption(tcp.ProtocolNumber, &small); err != nil {
				t.Fatal(err)
			}
			program, err := dialTCP(t, programs, versions[0].server())
			if err != nil {
				t.Fatal(err)
			}
			server, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			server.SetDeadline(time.Now().Add(testTimeout))
			data := sendUntilFull(t, program)
			if test.ended {
				program.CloseWrite()
			}
			// As soon as the server reads a little, there is space for the last part.
			var got []byte
			for buffer := make([]byte, 4<<10); len(got) == 0 || test.ended && !isConfirmed(programs); time.Sleep(time.Millisecond) {
				n, err := server.Read(buffer)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, buffer[:n]...)
			}
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				test.end(process, device, cleanup)
				process.Wait()
			}()
			if !test.complete {
				<-ended // There is nothing to wait for.
			} else {
				time.Sleep(100 * time.Millisecond)
			}
			rest, err := io.ReadAll(server)
			got = append(got, rest...)
			switch {
			case test.complete && (err != nil || !bytes.Equal(got, data)):
				t.Errorf("The server has got %d of %d bytes (%v).", len(got), len(data), err)
			case !test.complete && !errors.Is(err, syscall.ECONNRESET):
				t.Errorf("The server has got %d bytes and the error %v, want a reset.", len(got), err)
			}
			<-ended
		})
	}
}

// sendUntilFull lets a program send data until no buffer on the way to the server has space for more, and returns it.
func sendUntilFull(t *testing.T, program *gonet.TCPConn) (data []byte) {
	t.Helper()
	// The stack keeps more than that. A slow machine can need a moment before anything arrives there.
	const minimum = 512 << 10
	for deadline := time.Now().Add(testTimeout); ; {
		part := make([]byte, 64<<10)
		rand.Read(part)
		program.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		n, _ := program.Write(part)
		data = append(data, part[:n]...)
		if n == 0 && len(data) >= minimum {
			return data
		}
		if time.Now().After(deadline) {
			t.Fatalf("The buffers have only taken %d bytes.", len(data))
		}
	}
}

// listenSlowly returns a listener whose connections transfer only little data at once. Otherwise, the kernel would keep so
// much that nothing would be left in the stack.
func listenSlowly(t *testing.T) net.Listener {
	t.Helper()
	config := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var optionErr error
		err := conn.Control(func(fd uintptr) {
			optionErr = errors.Join(
				unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1400),
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 32<<10),
			)
		})
		return errors.Join(err, optionErr)
	}}
	listener, err := config.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

// isConfirmed says whether the other side has confirmed the receipt of everything that a program has sent, including the
// end of the stream.
func isConfirmed(programs *stack.Stack) bool {
	return slices.ContainsFunc(programs.RegisteredEndpoints(), func(endpoint stack.TransportEndpoint) bool {
		connection, ok := endpoint.(*tcp.Endpoint)
		return ok && connection.EndpointState() == tcp.StateFinWait2
	})
}

// TestProcessDatagrams makes sure that datagrams that the stack has not read yet at its end still reach their destination.
func TestProcessDatagrams(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetDeadline(time.Now().Add(testTimeout))
	process, device, cleanup, err := startProcess(t, t.Context(), newConfig(server.LocalAddr().(*net.UDPAddr).AddrPort()))
	if err != nil {
		t.Fatal(err)
	}
	if err := process.process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	const count = 5 // The replacement for the device has space for ten packets.
	program := dialUDP(t, newProgramsAt(t, device), versions[0].server())
	for range count {
		if _, err := program.Write([]byte("last message")); err != nil {
			t.Fatal(err)
		}
	}
	if err := cleanup.Run(); err != nil { // The process continues with the signal to end.
		t.Error(err)
	}
	for i := range count {
		if _, err := server.Read(make([]byte, 100)); err != nil {
			t.Fatalf("The server has got only %d of %d datagrams (%v).", i, count, err)
		}
	}
}

// TestProcessDatagramsWithProxy does the same with a proxy. It only passes the datagrams on as long as the process exists.
func TestProcessDatagramsWithProxy(t *testing.T) {
	for name, test := range map[string]struct {
		association, datagram time.Duration // what the proxy needs
		before                bool          // whether there are other datagrams some time before the last one
	}{
		"fast proxy":           {},
		"slow proxy":           {association: 2 * settlingTime, datagram: settlingTime / 3},
		"existing association": {datagram: settlingTime / 3, before: true},
	} {
		t.Run(name, func(t *testing.T) {
			p := startTestProxy(t, &testProxy{associationDelay: test.association, datagramDelay: test.datagram})
			_, device, cleanup, err := startProcess(t, t.Context(), p.config())
			if err != nil {
				t.Fatal(err)
			}
			program := dialUDP(t, newProgramsAt(t, device), netip.AddrPortFrom(proxiedServers["IPv4"], 514))
			want := 1
			if test.before {
				program.Write([]byte("message"))
				if _, err := program.Read(make([]byte, 100)); err != nil {
					t.Fatal(err)
				}
				want++
				time.Sleep(2 * settlingTime)
			}
			if _, err := program.Write([]byte("last message")); err != nil {
				t.Fatal(err)
			}
			if err := cleanup.Run(); err != nil {
				t.Error(err)
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.passed != want {
				t.Errorf("The proxy has passed on %d datagrams instead of %d.", p.passed, want)
			}
		})
	}
}

// TestFinish checks that the stack does not end before it has read and passed on the last packets of the programs.
func TestFinish(t *testing.T) {
	destination, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer destination.Close()
	inner, outer := newDevices(t)
	device, err := newDevice(outer, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newStack(device, newConfig(destination.LocalAddr().(*net.UDPAddr).AddrPort()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stack.Close)
	if _, err := dialUDP(t, newProgramsAt(t, inner), versions[0].server()).Write([]byte("last message")); err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		(&server{stack: s, device: device}).finish()
	}()
	select {
	case <-finished:
		t.Fatal("The stack does not wait although it has not read the packet yet.")
	case <-time.After(20 * time.Millisecond):
	}
	go device.receive()
	<-finished
	socket, err := destination.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	socket.Read(func(fd uintptr) bool { // This does not wait, because the message has to be there already.
		got := make([]byte, 100)
		if n, _, err := unix.Recvfrom(int(fd), got, unix.MSG_DONTWAIT); err != nil || string(got[:n]) != "last message" {
			t.Errorf("got %q and the error %v", got[:max(n, 0)], err)
		}
		return true
	})
}

func TestWithNumericZone(t *testing.T) {
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	for address, want := range map[string]string{
		"[fe80::1%lo]:53": netip.AddrPortFrom(netip.MustParseAddr("fe80::1").WithZone(strconv.Itoa(loopback.Index)), 53).String(),
		"[fe80::1%7]:53":  "[fe80::1%7]:53",
		"[fe80::1]:53":    "[fe80::1]:53",
		"127.0.0.1:53":    "127.0.0.1:53",
	} {
		if got := withNumericZone(netip.MustParseAddrPort(address)); got.String() != want {
			t.Errorf("got %s for %s, want %s", got, address, want)
		}
	}
}
