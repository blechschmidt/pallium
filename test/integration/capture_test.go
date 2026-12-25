package integration

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/capture"
)

// TestCapture checks that a recording contains all packets of a network interface.
func TestCapture(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	a, b := newHost(t), newHost(t)
	cable(t, a, "eth0", b, "eth0")
	for i, h := range []host{a, b} {
		h.shell(t, fmt.Sprintf("ip link set eth0 up; ip address add 192.0.2.%[1]d/24 dev eth0; ip address add 2001:db8::%[1]d/64 dev eth0 nodad", i+1))
	}
	for _, test := range []struct {
		name string
		run  func(t *testing.T, a, b host)
	}{
		{"burst", testCaptureBurst},
		{"stream", testCaptureStream},
		{"virtual LAN", testCaptureVLAN},
		{"interruption", testCaptureInterruption},
		{"overload", testCaptureOverload},
		{"errors", testCaptureErrors},
	} {
		t.Run(test.name, func(t *testing.T) { test.run(t, a, b) })
	}
}

// record records the packets of the interface eth0. The result returns what tcpdump makes of the recording.
func (h host) record(t *testing.T) (packets func(arguments ...string) []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "packets.pcap")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	recording, err := capture.Start(h, "eth0", file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { recording.Stop() })
	return func(arguments ...string) []string {
		t.Helper()
		if err := recording.Stop(); err != nil {
			t.Error(err)
		}
		// The option -K ignores wrong checksums, because the kernel leaves their calculation to the interface. With -Z, tcpdump
		// does not change to another user, who does not exist in a user namespace.
		cmd := exec.CommandContext(t.Context(), "tcpdump", append([]string{"-n", "-t", "-K", "-Z", "root", "-r", path}, arguments...)...)
		var messages bytes.Buffer
		cmd.Stderr = &messages
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("tcpdump cannot read the recording: %v\n%s", err, &messages)
		}
		return strings.FieldsFunc(string(out), func(r rune) bool { return r == '\n' })
	}
}

// dial opens a connection to a port of another host.
func (h host) dial(t *testing.T, network, address string) (conn net.Conn) {
	t.Helper()
	err := h.Do(func() (err error) {
		conn, err = net.Dial(network, address)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// testCaptureBurst sends many packets as fast as possible, and ends the recording immediately after the last one.
func testCaptureBurst(t *testing.T, a, b host) {
	const count = 20000
	conn := a.dial(t, "udp", "192.0.2.2:9")
	conn.Write([]byte("The first packet has to wait until the address is known."))
	b.shell(t, "ping -q -c 1 -W 20 192.0.2.1 > /dev/null")
	sent, received := a.record(t), b.record(t)
	for i := range count {
		// Nobody listens at the port, so the kernel reports an error from time to time instead of sending the packet.
		for {
			if _, err := fmt.Fprintf(conn, "#%05d#", i); err == nil {
				break
			}
		}
	}
	number := regexp.MustCompile(`#(\d{5})#`)
	for name, packets := range map[string]func(...string) []string{"sender": sent, "receiver": received} {
		found := number.FindAllStringSubmatch(strings.Join(packets("-A", "udp and dst port 9"), "\n"), -1)
		for i, match := range found {
			if want := fmt.Sprintf("%05d", i); match[1] != want {
				t.Errorf("%s: got the packet %s instead of %s", name, match[1], want)
				break
			}
		}
		if len(found) != count {
			t.Errorf("%s: the recording contains %d packets", name, len(found))
		}
	}
}

// receive accepts a connection to an address of the host, and returns how much data it has transferred until its end.
func (h host) receive(t *testing.T, address string) <-chan int64 {
	t.Helper()
	var listener net.Listener
	err := h.Do(func() (err error) {
		listener, err = net.Listen("tcp", address)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	received := make(chan int64, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		n, _ := io.Copy(io.Discard, conn)
		conn.Close()
		received <- n
	}()
	return received
}

// testCaptureStream transfers data. The kernel combines the packets of a connection to larger ones.
func testCaptureStream(t *testing.T, a, b host) {
	const size = 8 << 20 // The kernel can store all of it if the computer is busy.
	received := b.receive(t, "[2001:db8::2]:80")
	packets := a.record(t)
	conn := a.dial(t, "tcp", "[2001:db8::2]:80")
	if _, err := conn.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	conn.(*net.TCPConn).CloseWrite()
	if n := <-received; n != size {
		t.Fatalf("got only %d bytes", n)
	}
	// If the computer is busy, the kernel sends some data twice. The sequence numbers show how much there really is.
	var first, total, longest uint32
	for _, line := range packets("-S", "dst port 80") {
		match := regexp.MustCompile(` seq (\d+).* length (\d+)`).FindStringSubmatch(line)
		if match == nil {
			continue // The packet does not contain data.
		}
		number, _ := strconv.ParseUint(match[1], 10, 32)
		length, _ := strconv.ParseUint(match[2], 10, 32)
		if strings.Contains(line, "Flags [S]") {
			first = uint32(number) + 1
			continue
		}
		position := uint32(number) - first
		if position > total {
			t.Fatalf("after %d bytes, got the packet %q", total, line)
		}
		total, longest = max(total, position+uint32(length)), max(longest, uint32(length))
	}
	if total != size || longest <= 1500 {
		t.Errorf("the packets contain %d of %d bytes, and the longest one %d", total, size, longest)
	}
}

// testCaptureVLAN checks that the recording contains the tags of virtual LANs, which the kernel stores separately.
func testCaptureVLAN(t *testing.T, a, b host) {
	for i, h := range []host{a, b} {
		h.shell(t, fmt.Sprintf("ip link add link eth0 name vlan type vlan id 1234; ip address add 198.51.100.%d/24 dev vlan; ip link set vlan up", i+1))
		t.Cleanup(func() { h.shell(t, "ip link delete vlan") })
	}
	packets := a.record(t)
	a.shell(t, "ping -q -c 1 -W 20 198.51.100.2 > /dev/null")
	lines := packets("-e", "vlan 1234 and icmp")
	if len(lines) != 2 || !strings.Contains(lines[0], "vlan 1234") || !strings.Contains(lines[0], "198.51.100.1 > 198.51.100.2: ICMP echo request") ||
		!strings.Contains(lines[1], "198.51.100.2 > 198.51.100.1: ICMP echo reply") {
		t.Errorf("got the packets\n%s", strings.Join(lines, "\n"))
	}
}

// testCaptureInterruption deactivates the interface during the recording.
func testCaptureInterruption(t *testing.T, a, b host) {
	packets := a.record(t)
	ping := func(sequence int) {
		t.Helper()
		b.waitForLink(t, "eth0")
		a.shell(t, fmt.Sprintf("ping -q -c 1 -W 20 -e %d 192.0.2.2 > /dev/null", sequence))
	}
	ping(1)
	a.shell(t, "ip link set eth0 down; ip link set eth0 up")
	ping(2)
	want := []string{"id 1", "id 1", "id 2", "id 2"}
	lines := packets("icmp")
	for i, line := range lines {
		if len(lines) != len(want) || !strings.Contains(line, want[i]+", ") {
			t.Fatalf("got the packets\n%s", strings.Join(lines, "\n"))
		}
	}
	if len(lines) != len(want) {
		t.Errorf("got %d packets", len(lines))
	}
}

// slowWriter needs as much time as a disk that stores 8 MiB per second.
type slowWriter struct{}

func (slowWriter) Write(data []byte) (int, error) {
	time.Sleep(time.Duration(len(data)) * time.Second / (8 << 20))
	return len(data), nil
}

// testCaptureOverload ends a recording while more packets arrive than the disk can store. This must not take until the
// other side has nothing to send any more.
func testCaptureOverload(t *testing.T, a, b host) {
	b.receive(t, "192.0.2.2:80")
	conn := a.dial(t, "tcp", "192.0.2.2:80")
	recording, err := capture.Start(b, "eth0", slowWriter{})
	if err != nil {
		t.Fatal(err)
	}
	var sending sync.WaitGroup
	sending.Go(func() {
		for data := make([]byte, 1<<20); ; {
			if _, err := conn.Write(data); err != nil {
				return
			}
		}
	})
	time.Sleep(time.Second)
	end := make(chan error, 1)
	go func() { end <- recording.Stop() }()
	select {
	case err := <-end:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(waitTime):
		t.Error("The recording does not end.")
	}
	conn.Close()
	sending.Wait()
}

// limitedWriter fails as soon as it has to store more than the given number of bytes.
type limitedWriter int

func (w *limitedWriter) Write(data []byte) (int, error) {
	if len(data) > int(*w) {
		return 0, errors.New("no space")
	}
	*w -= limitedWriter(len(data))
	return len(data), nil
}

func testCaptureErrors(t *testing.T, a, _ host) {
	_, err := capture.Start(a, "missing", io.Discard)
	if want := "cannot record the packets of the network interface missing: no such device"; err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %s", err, want)
	}
	space := limitedWriter(0)
	_, err = capture.Start(a, "eth0", &space)
	if want := "cannot record the packets of the network interface eth0: no space"; err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %s", err, want)
	}
	space = 100
	recording, err := capture.Start(a, "eth0", &space)
	if err != nil {
		t.Fatal(err)
	}
	a.shell(t, "ping -q -c 2 -W 20 192.0.2.2 > /dev/null")
	err = recording.Stop()
	if want := "the recording of the packets of the network interface eth0 is not complete: no space"; err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %s", err, want)
	}
	if again := recording.Stop(); again != err {
		t.Errorf("got another error the second time: %v", again)
	}
}
