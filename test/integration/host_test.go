package integration

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/test/services"
)

// host is a computer on which sessions run: the client of a lab, a set of namespaces, or the virtual machine itself.
type host struct {
	network.Space
	// shell runs a shell script on the host and returns its output. The script must not fail.
	shell func(t *testing.T, script string) string
}

// thisMachine is the virtual machine itself. Tests that change its routes need the reboot timer.
var thisMachine = host{network.Current, func(t *testing.T, script string) string {
	t.Helper()
	ctx, cancel := scriptContext(t)
	defer cancel()
	return commandOutput(t, exec.CommandContext(ctx, "sh", "-ec", script))
}}

// scriptContext returns a context that is also valid during the cleanup of the test.
func scriptContext(t *testing.T) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(t.Context()), waitTime)
}

// clientOf returns the client of a lab.
func clientOf(lab *services.Lab) host {
	return host{lab.Client, func(t *testing.T, script string) string {
		t.Helper()
		ctx, cancel := scriptContext(t)
		defer cancel()
		return commandOutput(t, lab.Client.Command(ctx, "sh", "-ec", script))
	}}
}

// newHost returns a new set of namespaces that stands for a computer of its own.
func newHost(t *testing.T) host {
	t.Helper()
	return inSet(createSet(t, netns.Config{}))
}

// inSet returns a set of namespaces as a host.
func inSet(set *netns.Namespace) host {
	return host{set, func(t *testing.T, script string) string {
		t.Helper()
		return shell(t, set.Start, script)
	}}
}

// networkState returns everything that a session could change in the network of the host, with a line for each detail.
// Only what changes all the time is missing, such as counters.
func (h host) networkState(t *testing.T) string {
	t.Helper()
	const complete = "complete: yes"
	state := h.shell(t, `
		{
			echo '=== link:'; ip -oneline -details link
			echo '=== address:'; ip -oneline address
			for version in 4 6; do
				echo "=== IPv$version:"; printf 'route show table all\nrule show\n' | ip -$version -batch -
			done
			echo '=== firewall:'; nft list ruleset
			ethtool -k '*'
			echo '=== parameter:'; cd /proc/sys/net; grep -rs . core ipv4 ipv6 || true # Some files cannot be read.
			echo '=== complete:'; echo yes
		} | awk '
			/^(===|Features for) / { section = $NF; next }
			{
				gsub(/ (valid_lft|preferred_lft|expires) [0-9]+sec/, "")
				gsub(/ counter packets [0-9]+ bytes [0-9]+/, " counter")
				print section, $0
			}'`)
	if !strings.HasSuffix(state, complete) {
		t.Fatalf("cannot determine the state of the network:\n%s", state)
	}
	return state
}

// expectState compares the network with an earlier state.
func (h host) expectState(t *testing.T, want string) {
	t.Helper()
	if difference := compareLines(want, h.networkState(t)); difference != "" {
		t.Errorf("the network of the host has changed:\n%s", difference)
	}
}

// expectRestored checks at the end of the test that everything is as it is now. All sessions that start later have ended
// by then.
func (h host) expectRestored(t *testing.T) {
	t.Helper()
	before := h.networkState(t)
	t.Cleanup(func() { h.expectState(t, before) })
}

// compareLines returns the lines that are missing (-) or additional (+), or nothing if both texts are equal.
func compareLines(before, after string) string {
	if before == after {
		return ""
	}
	old, new := strings.Split(before, "\n"), strings.Split(after, "\n")
	var difference []string
	for _, line := range old {
		if !slices.Contains(new, line) {
			difference = append(difference, "- "+line)
		}
	}
	for _, line := range new {
		if !slices.Contains(old, line) {
			difference = append(difference, "+ "+line)
		}
	}
	if difference != nil {
		return strings.Join(difference, "\n")
	}
	first := 0
	for first < min(len(old), len(new)) && old[first] == new[first] {
		first++
	}
	excerpt := func(lines []string) string { return strings.Join(lines[first:min(first+3, len(lines))], "\n") }
	return fmt.Sprintf("the same lines have another order or number, starting with the line %d:\n%s\ninstead of\n%s",
		first+1, excerpt(new), excerpt(old))
}

// cables is the number of cables so far.
var cables atomic.Uint32

// cable connects two hosts with a pair of network interfaces.
func cable(t *testing.T, a network.Space, nameA string, b network.Space, nameB string) {
	t.Helper()
	number := byte(cables.Add(1))
	var namespace *os.File
	err := b.Do(func() (err error) {
		namespace, err = os.Open("/proc/thread-self/ns/net")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer namespace.Close()
	err = a.Do(func() error {
		attributes := netlink.NewLinkAttrs()
		// udev would replace a random address a moment later. Packets to the old one would be lost.
		attributes.Name, attributes.HardwareAddr = nameA, net.HardwareAddr{2, 0, 0, 1, number, 1}
		return netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: attributes, PeerName: nameB, PeerHardwareAddr: net.HardwareAddr{2, 0, 0, 1, number, 2},
			PeerNamespace: netlink.NsFd(int(namespace.Fd())),
		})
	})
	if err != nil {
		t.Fatalf("cannot create the interfaces %s and %s: %v", nameA, nameB, err)
	}
}

// waitForLink waits until the kernel has finished the activation of an interface, which it does in the background.
func (h host) waitForLink(t *testing.T, name string) {
	t.Helper()
	eventually(t, func() error {
		out := h.shell(t, "ip -oneline link show dev "+name+"; ip -oneline -6 address show dev "+name+" scope link")
		if !strings.Contains(out, "state UP") || !strings.Contains(out, "inet6 fe80:") || strings.Contains(out, "tentative") {
			return fmt.Errorf("the interface is not ready:\n%s", out)
		}
		return nil
	})
}

// waitForRemoval waits until an interface does not exist any more. The kernel removes it in the background, together with
// the namespace at its other end.
func (h host) waitForRemoval(t *testing.T, name string) {
	t.Helper()
	eventually(t, func() error {
		if out := h.shell(t, "ip link show | grep ' "+name+"@' || true"); out != "" {
			return fmt.Errorf("the interface still exists: %s", out)
		}
		return nil
	})
}

// serveAddresses starts a web server that answers with the address of the client, like that of a lab. It listens on all
// addresses of the host.
func (h host) serveAddresses(t *testing.T) {
	t.Helper()
	var listener net.Listener
	err := h.Do(func() (err error) {
		listener, err = net.Listen("tcp", ":80")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, netip.MustParseAddrPort(r.RemoteAddr).Addr().Unmap())
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
}

const (
	// connectTimeout is for connections that must work, and blockedTimeout for those that must not. Every test that expects
	// the latter also contains the former, so a computer that is too slow does not look like a success.
	connectTimeout = 20 * time.Second
	blockedTimeout = 2 * time.Second
)

// option changes a socket before it is connected.
type option func(socket int) error

// withMark sets the mark of all packets, like the option --fwmark of ping.
func withMark(mark int) option {
	return func(socket int) error { return unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_MARK, mark) }
}

// fromAddress sets the address of the sender, which has to belong to the host.
func fromAddress(address netip.Addr) option {
	return func(socket int) error {
		if address.Is4() {
			return unix.Bind(socket, &unix.SockaddrInet4{Addr: address.As4()})
		}
		return unix.Bind(socket, &unix.SockaddrInet6{Addr: address.As16()})
	}
}

// fromPort sets the port of the sender.
func fromPort(port int) option {
	return func(socket int) error {
		address, err := unix.Getsockname(socket) // It is empty, but has the right type.
		switch address := address.(type) {
		case *unix.SockaddrInet4:
			address.Port = port
		case *unix.SockaddrInet6:
			address.Port = port
		}
		return errors.Join(err, unix.Bind(socket, address))
	}
}

// connect opens a connection from the host. It ends with a reset. Otherwise, its last packets could be repeated during the
// next test. Besides, there are servers that never close their end, such as the beacon outside of the virtual machine.
// QEMU would keep such a connection, and could ignore a later one with the same port.
func (h host) connect(address netip.AddrPort, timeout time.Duration, options ...option) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout, Control: func(_, _ string, conn syscall.RawConn) error {
		var errs []error
		err := conn.Control(func(socket uintptr) {
			for _, option := range options {
				errs = append(errs, option(int(socket)))
			}
		})
		return errors.Join(append(errs, err)...)
	}}
	var conn net.Conn
	err := h.Do(func() (err error) {
		if conn, err = dialer.DialContext(context.Background(), "tcp", address.String()); err != nil {
			return err
		}
		return conn.(*net.TCPConn).SetLinger(0)
	})
	return conn, err
}

// seenAs sends a request from the host to a web server and returns the address that the server sees.
func (h host) seenAs(server string, timeout time.Duration, options ...option) (string, error) {
	conn, err := h.connect(netip.AddrPortFrom(netip.MustParseAddr(server), 80), timeout, options...)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: api64.ipify.org\r\nConnection: close\r\n\r\n"); err != nil {
		return "", err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return strings.TrimSpace(string(body)), err
}

// expectSeenAs checks that a web server sees the given address when a program on the host sends a request.
func (h host) expectSeenAs(t *testing.T, server string, want netip.Addr, options ...option) {
	t.Helper()
	got, err := h.seenAs(server, connectTimeout, options...)
	if err != nil {
		t.Errorf("the server %s cannot be reached: %v", server, err)
	} else if got != want.String() {
		t.Errorf("the server %s sees the address %s instead of %s", server, got, want)
	}
}

// expectUnreachable checks that a program on the host cannot connect to a port.
func (h host) expectUnreachable(t *testing.T, address string) {
	t.Helper()
	conn, err := h.connect(netip.MustParseAddrPort(address), blockedTimeout)
	if err == nil {
		conn.Close()
		t.Errorf("a connection to %s is possible", address)
	}
}

// expectRejected checks that a program on the host cannot connect to a web server, and that it gets to know this at once.
func (h host) expectRejected(t *testing.T, server string) {
	t.Helper()
	conn, err := h.connect(netip.AddrPortFrom(netip.MustParseAddr(server), 80), connectTimeout)
	if err == nil {
		conn.Close()
		t.Errorf("a connection to %s is possible", server)
	} else if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.EHOSTUNREACH) {
		t.Errorf("got the error %v for %s, want one that says that there is no route", err, server)
	}
}

// listen starts a server that accepts all connections on a port of the host, and closes them.
func (h host) listen(t *testing.T, port uint16) {
	t.Helper()
	var listener net.Listener
	err := h.Do(func() (err error) {
		listener, err = net.Listen("tcp", fmt.Sprint(":", port))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
}
