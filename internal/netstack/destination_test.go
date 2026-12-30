package netstack

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/relay"
)

func TestDestination(t *testing.T) {
	addresses := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/28"), netip.MustParsePrefix("fd00::1/64")}
	for _, test := range []struct {
		dns, address string
		want         string // The program reaches this address. If it is empty, the reason is the next field.
		reason       rejection
	}{
		{"", "192.0.2.80:80", "192.0.2.80:80", accepted},
		{"", "[2001:db8::80]:80", "[2001:db8::80]:80", accepted},
		{"", "10.0.0.17:80", "10.0.0.17:80", accepted},
		{"", "169.254.169.254:80", "169.254.169.254:80", accepted},
		// These are the computer itself.
		{"", "127.0.0.1:80", "", hostUnreachable},
		{"", "127.255.255.254:80", "", hostUnreachable},
		{"", "0.0.0.0:80", "", hostUnreachable},
		{"", "0.1.2.3:80", "", hostUnreachable},
		{"", "[::1]:80", "", hostUnreachable},
		{"", "[::]:80", "", hostUnreachable},
		{"", "[::127.0.0.1]:80", "", hostUnreachable},
		{"", "[::ffff:127.0.0.1]:80", "", hostUnreachable},
		{"", "[::ffff:192.0.2.80]:80", "", hostUnreachable},
		// Nobody can forward these.
		{"", "224.0.0.251:5353", "", hostUnreachable},
		{"", "255.255.255.255:67", "", hostUnreachable},
		{"", "[ff02::fb]:5353", "", hostUnreachable},
		{"", "[fe80::1]:80", "", hostUnreachable},
		// The network of the device contains only the stack and the programs.
		{"", "10.0.0.5:80", "", hostUnreachable},
		{"", "[fd00::5]:80", "", hostUnreachable},
		{"", "10.0.0.1:80", "", refused},
		{"", "10.0.0.1:53", "", refused},
		// A local DNS server
		{"127.0.0.53:53", "10.0.0.1:53", "127.0.0.53:53", accepted},
		{"127.0.0.53:53", "10.0.0.1:80", "", refused},
		{"127.0.0.53:53", "127.0.0.53:53", "", hostUnreachable},
		{"127.0.0.53:53", "[fd00::1]:53", "", refused},
		{"[::1]:5353", "[fd00::1]:53", "[::1]:5353", accepted},
		{"[::1]:5353", "10.0.0.1:53", "", refused},
		{"[fe80::1%2]:53", "[fd00::1]:53", "[fe80::1%2]:53", accepted},
	} {
		config := Config{Addresses: addresses}
		if test.dns != "" {
			config.DNS = netip.MustParseAddrPort(test.dns)
		}
		address := netip.MustParseAddrPort(test.address)
		got, reason := config.destination(address)
		var want netip.AddrPort
		if test.want != "" {
			want = netip.MustParseAddrPort(test.want)
		}
		if got != want || reason != test.reason {
			t.Errorf("%s with the DNS server %q: got %v, %v, want %v, %v", address, test.dns, got, reason, want, test.reason)
		}
		if reason != accepted {
			continue
		}
		sender := netip.AddrPortFrom(got.Addr().WithZone(""), got.Port()) // The kernel provides no zone.
		if source := config.source(sender); source != address {
			t.Errorf("An answer from %s with the DNS server %q comes from %v, want %v.", sender, test.dns, source, address)
		}
	}
}

// TestSource makes sure that other processes of the host cannot send datagrams to programs.
func TestSource(t *testing.T) {
	config := Config{
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/28")}, DNS: netip.MustParseAddrPort("127.0.0.53:53"),
	}
	for _, sender := range []string{"127.0.0.1:53", "127.0.0.53:80", "[::1]:53", "10.0.0.1:53", "10.0.0.5:80"} {
		if source := config.source(netip.MustParseAddrPort(sender)); source.IsValid() {
			t.Errorf("Programs get datagrams from %s, which seem to come from %s.", sender, source)
		}
	}
}

func TestUnavailable(t *testing.T) {
	clear(Unavailable())
	if (Config{}).isAvailable(netip.MustParseAddr("127.0.0.1")) {
		t.Error("The caller has changed the networks that are not available.")
	}
}

func TestRejectionOf(t *testing.T) {
	for _, test := range []struct {
		err  error
		want rejection
	}{
		{nil, accepted},
		{unix.ECONNREFUSED, refused},
		{os.NewSyscallError("connect", unix.ENETUNREACH), networkUnreachable},
		{unix.EADDRNOTAVAIL, networkUnreachable},
		{unix.EHOSTUNREACH, hostUnreachable},
		{unix.EPERM, prohibited},
		{unix.EMFILE, lost},
		{unix.EAGAIN, lost},
		{errors.New("timeout"), lost},
	} {
		if got := rejectionOf(test.err); got != test.want {
			t.Errorf("rejectionOf(%v) = %v, want %v", test.err, got, test.want)
		}
	}
}

func TestSockaddr(t *testing.T) {
	for _, text := range []string{"192.0.2.1:53", "[2001:db8::1]:53"} {
		address := netip.MustParseAddrPort(text)
		if got := fromSockaddr(relay.Sockaddr(address)); got != address {
			t.Errorf("got %s, want %s", got, address)
		}
	}
	address := relay.Sockaddr(netip.MustParseAddrPort("[fe80::1%7]:53"))
	if zone := address.(*unix.SockaddrInet6).ZoneId; zone != 7 {
		t.Errorf("got the zone %d", zone)
	}
	if got := fromSockaddr(address); got != netip.MustParseAddrPort("[fe80::1]:53") {
		t.Errorf("got %s", got)
	}
}
