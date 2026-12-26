package tunnel

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/wireguard"
)

func TestWireGuardMTU(t *testing.T) {
	for link, want := range map[int]int{
		0:     1420, // the default of the kernel for a link
		1500:  1420,
		65520: 1420, // the network stack in user space
		1420:  1340, // the tunnel of a previous hop
		1360:  1280,
		1280:  1280, // Larger packets are fragmented, because IPv6 does not permit a smaller MTU.
	} {
		c := Config{Uplink: Uplink{Link: network.Link{MTU: link}}}
		if got := c.wireGuardMTU(); got != want {
			t.Errorf("got the MTU %d for a link with %d, want %d", got, link, want)
		}
	}
}

func TestRoutesBehind(t *testing.T) {
	peers := []wireguard.Peer{
		{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
		{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("192.0.2.0/24")}},
		{},
	}
	ip4, ip6 := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2")
	for _, test := range []struct {
		own  []netip.Addr
		want string
	}{
		{nil, "[]"},
		{[]netip.Addr{ip4}, "[0.0.0.0/0 192.0.2.0/24]"},
		{[]netip.Addr{ip6}, "[::/0 2001:db8::/32]"},
		{[]netip.Addr{ip6, ip4}, "[0.0.0.0/0 ::/0 2001:db8::/32 192.0.2.0/24]"},
	} {
		if got := fmt.Sprint(routesBehind(peers, test.own)); got != test.want {
			t.Errorf("got the networks %s for the addresses %v, want %s", got, test.own, test.want)
		}
	}
}
