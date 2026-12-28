package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/nft"
)

func TestParseSockets(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the examples are from a computer with another byte order")
	}
	for _, test := range []struct{ name, table, want string }{
		{"IPv4", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 16528 1 0000000000000000 100 0 0 10 0
   1: 0100090A:0016 0200090A:ACA6 04 000A9B01:00000010 00:00000000 00000000     0        0 16529 2 0000000000000000 20 0 0 10 -1
`, "0.0.0.0:22 0.0.0.0:0 10 0 0 16528, 10.9.0.1:22 10.9.0.2:44198 4 695041 16 16529"},
		{"IPv6", `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1
   1: 0000000000000000FFFF00000100090A:0050 0000000000000000FFFF00000200090A:0400 01 00000000:00000000 00:00000000 00000000     0        0 2
   2: B80D0120000000000000000001000000:0050 B80D0120000000000000000002000000:FFFF 01 00000000:00000000 00:00000000 00000000     0        0 3
`, "[::]:80 [::]:0 10 0 0 1, 10.9.0.1:80 10.9.0.2:1024 1 0 0 2, [2001:db8::1]:80 [2001:db8::2]:65535 1 0 0 3"},
		{"listed twice", `titles
 0: 0100090A:0016 0200090A:ACA6 01 00000100:00000000 0 0 0 0 5
 1: 0100090A:0016 0200090A:ACA7 01 00000001:00000000 0 0 0 0 6
 2: 0100090A:0016 0200090A:ACA6 04 00000002:00000003 0 0 0 0 5
`, "10.9.0.1:22 10.9.0.2:44198 4 2 3 5, 10.9.0.1:22 10.9.0.2:44199 1 1 0 6"},
		{"several programs", `titles
 0: 00000000:0016 00000000:0000 0A 0:0 0 0 0 0 5
 1: 00000000:0016 00000000:0000 0A 0:0 0 0 0 0 6
`, "0.0.0.0:22 0.0.0.0:0 10 0 0 5, 0.0.0.0:22 0.0.0.0:0 10 0 0 6"},
		{"no sockets", "titles\n", ""},
		{"empty", "", ""},
		{"incomplete line", "titles\n 0: 00000000:0016 00000000:0000 0A\n", `unexpected line " 0: 00000000:0016 00000000:0000 0A"`},
		{"no port", "titles\n 0: 00000000 00000000:0000 0A 0:0 0 0 0 0 0\n", `strconv.ParseUint: parsing "": invalid syntax`},
		{
			"no hexadecimal number", "titles\n 0: 0000000g:0016 00000000:0000 0A 0:0 0 0 0 0 0\n",
			"encoding/hex: invalid byte: U+0067 'g'",
		},
		{"unknown length", "titles\n 0: 0000000000:0016 00000000:0000 0A 0:0 0 0 0 0 0\n", `invalid address "0000000000:0016"`},
		{"no state", "titles\n 0: 00000000:0016 00000000:0000 x 0:0 0 0 0 0 0\n", `strconv.ParseUint: parsing "x": invalid syntax`},
		{"no queue for sending", "titles\n 0: 00000000:0016 00000000:0000 0A x:0 0 0 0 0 0\n", `strconv.ParseUint: parsing "x": invalid syntax`},
		{"no queue for receiving", "titles\n 0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0\n", `strconv.ParseUint: parsing "": invalid syntax`},
		{"no inode", "titles\n 0: 00000000:0016 00000000:0000 0A 0:0 0 0 0 0 x\n", `strconv.ParseUint: parsing "x": invalid syntax`},
	} {
		t.Run(test.name, func(t *testing.T) {
			sockets, err := parseSockets(strings.NewReader(test.table))
			var texts []string
			for _, s := range sockets {
				texts = append(texts, fmt.Sprint(s.local, " ", s.remote, " ", s.state, s.unconfirmed, s.unread, s.inode))
			}
			got := strings.Join(texts, ", ")
			if err != nil {
				got = err.Error()
			}
			if got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestListSockets(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0", "[::]:0"} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Logf("cannot listen on %s: %v", address, err)
			continue
		}
		defer listener.Close()
		own := listener.Addr().(*net.TCPAddr).AddrPort()
		target := own
		if own.Addr().IsUnspecified() { // An IPv4 connection of an IPv6 socket
			target = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), own.Port())
		}
		client, err := net.Dial("tcp", target.String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		sockets, err := listSockets(nft.TCP)
		if err != nil {
			t.Fatal(err)
		}
		for i := range sockets {
			sockets[i].inode = 0 // See TestSocketsOf.
		}
		from := client.LocalAddr().(*net.TCPAddr).AddrPort()
		for _, want := range []socket{
			// The program has not accepted the connection yet.
			{local: own, remote: netip.AddrPortFrom(unspecified(own.Addr()), 0), state: unix.BPF_TCP_LISTEN, unread: 1},
			{local: target, remote: from, state: unix.BPF_TCP_ESTABLISHED},
			{local: from, remote: target, state: unix.BPF_TCP_ESTABLISHED},
		} {
			if !slices.Contains(sockets, want) {
				t.Errorf("%s: the list does not contain the socket %v", address, want)
			}
		}
	}
}

func TestAreConnected(t *testing.T) {
	const titles = "titles\n"
	const loopback, other = "0100007F:0035", "0100090A:0016"
	line := func(local, remote string) string { return " 0: " + local + " " + remote + " 01 0:0 0 0 0 0 5\n" }
	for _, test := range []struct {
		name, tcp, udp string
		want           bool
	}{
		{"nothing", "", "", false},
		{"TCP connection", line(other, "0200090A:ACA6"), "", true},
		{"TCP listener", line("00000000:0016", "00000000:0000"), "", false},
		{"TCP connection within the computer", line(loopback, "0100007F:ACA6"), "", false},
		{"UDP connection", "", line(other, "0200090A:ACA6"), true},
		{"UDP without connection", "", line("00000000:D431", "00000000:0000"), true},
		{"UDP listener for the computer", "", line(loopback, "00000000:0000"), false},
		{"one of several", line(loopback, "0100007F:ACA6") + line(other, "0200090A:ACA6"), line(loopback, "00000000:0000"), true},
	} {
		tcp, tcpErr := parseSockets(strings.NewReader(titles + test.tcp))
		udp, udpErr := parseSockets(strings.NewReader(titles + test.udp))
		if err := errors.Join(tcpErr, udpErr); err != nil {
			t.Fatal(err)
		}
		if got := areConnected(tcp, udp); got != test.want {
			t.Errorf("%s: got %t, want %t", test.name, got, test.want)
		}
	}
}

// TestIsConnected checks that the sockets of other processes have no influence.
func TestIsConnected(t *testing.T) {
	other := exec.Command("sleep", "60")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		other.Process.Kill()
		other.Wait()
	}()
	socket, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	for pid, want := range map[int]bool{os.Getpid(): true, other.Process.Pid: false} {
		if got, err := RelayOf(Current, pid).IsConnected(); got != want || err != nil {
			t.Errorf("got %t for the process %d (%v), want %t", got, pid, err, want)
		}
	}
	reason := errors.New("the reason")
	if _, err := (Relay{Space: Current, PIDs: func() ([]int, error) { return nil, reason }}).IsConnected(); err != reason {
		t.Errorf("got the error %v, want %v", err, reason)
	}
}

func TestClassify(t *testing.T) {
	var sockets []socket
	for _, text := range []string{
		"0.0.0.0:22 0.0.0.0:0", "[::]:80 [::]:0", "127.0.0.1:40001 0.0.0.0:0", "192.0.2.1:8080 0.0.0.0:0", // servers
		"192.0.2.1:22 198.51.100.7:50000", "[2001:db8::1]:80 [2001:db8::7]:50000", "192.0.2.1:80 198.51.100.7:50001",
		"203.0.113.1:22 198.51.100.7:50000", // the same port for another address of the computer
		"192.0.2.1:8080 198.51.100.7:50002",
		"192.0.2.1:40000 198.51.100.7:22", "[2001:db8::1]:40000 [2001:db8::7]:443", // opened by the computer itself
		"192.0.2.1:40001 198.51.100.7:443", "203.0.113.1:8080 198.51.100.7:443", // The servers with these ports have other addresses.
		"127.0.0.1:22 127.0.0.1:50002", "[::1]:80 [::1]:50002", "127.0.0.1:50002 127.0.0.1:22",
	} {
		local, remote, _ := strings.Cut(text, " ")
		sockets = append(sockets, socket{local: netip.MustParseAddrPort(local), remote: netip.MustParseAddrPort(remote)})
	}
	connection := func(port uint16, remote string) nft.Connection {
		return nft.Connection{LocalPort: port, Remote: netip.MustParseAddrPort(remote)}
	}
	want := connections{
		protocol: nft.UDP,
		incoming: []nft.Connection{
			connection(22, "198.51.100.7:50000"), connection(80, "198.51.100.7:50001"), connection(80, "[2001:db8::7]:50000"), connection(8080, "198.51.100.7:50002"),
		},
		outgoing: []nft.Connection{
			connection(8080, "198.51.100.7:443"), connection(40000, "198.51.100.7:22"), connection(40000, "[2001:db8::7]:443"), connection(40001, "198.51.100.7:443"),
		},
	}
	if got := classify(nft.UDP, sockets); !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
}

// TestListConnections checks that the lists contain connections of both protocols. The program has opened them itself.
func TestListConnections(t *testing.T) {
	existing, err := listConnections()
	if err != nil {
		t.Fatal(err)
	}
	if len(existing) != 2 || existing[0].protocol != nft.TCP || existing[1].protocol != nft.UDP {
		t.Fatalf("got %+v", existing)
	}
	// No packet is necessary for this connection. It fails without a route.
	conn, err := net.Dial("udp", "192.0.2.77:9")
	if err != nil {
		t.Skip(err)
	}
	defer conn.Close()
	want := nft.Connection{LocalPort: conn.LocalAddr().(*net.UDPAddr).AddrPort().Port(), Remote: netip.MustParseAddrPort("192.0.2.77:9")}
	if existing, err = listConnections(); err != nil || !slices.Contains(existing[1].outgoing, want) || slices.Contains(existing[1].incoming, want) {
		t.Errorf("got %+v (%v) without %v", existing, err, want)
	}
}

func unspecified(address netip.Addr) netip.Addr {
	if address.Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func TestHasListener(t *testing.T) {
	expect := func(port uint16, want bool) {
		t.Helper()
		if got, err := HasListener(Current, nft.UDP, port); err != nil || got != want {
			t.Errorf("got %v (%v), want %v", got, err, want)
		}
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	expect(port, true)
	conn.Close()
	// A client that uses the same port does not count, and neither does another server.
	loopback := net.IPv4(127, 0, 0, 1)
	client, err := net.DialUDP("udp", &net.UDPAddr{IP: loopback, Port: int(port)}, &net.UDPAddr{IP: loopback, Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	other, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	expect(port, false)
}
