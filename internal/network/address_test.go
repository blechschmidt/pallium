package network

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestPool(t *testing.T) {
	const preferred4, preferred6 = "10.112.108.0/22", "fd70:616c:6c69::/48"
	for _, test := range []struct {
		name    string
		version Version
		used    string
		want    string // the first two networks, or an error
	}{
		{"nothing in use", IPv4, "", "10.112.108.0/28 10.112.108.16/28"},
		{"a smaller network", IPv4, "10.112.108.5/32", "10.112.108.16/28 10.112.108.32/28"},
		{"a larger network", IPv4, "10.112.108.0/24 192.0.2.0/24", "10.112.109.0/28 10.112.109.16/28"},
		{"a gap", IPv4, "10.112.108.0/28 10.112.108.32/27", "10.112.108.16/28 10.112.108.64/28"},
		{"the end of the preferred block", IPv4, "10.112.108.0/23 10.112.110.0/24 10.112.111.0/25 10.112.111.128/26 " +
			"10.112.111.192/27 10.112.111.224/28", "10.112.111.240/28 10.0.0.0/28"},
		{"no preferred block", IPv4, preferred4, "10.0.0.0/28 10.0.0.16/28"},
		{"a VPN of a company", IPv4, "10.0.0.0/8 172.16.0.0/12", "192.168.0.0/28 192.168.0.16/28"},
		{"all private networks", IPv4, "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16", "198.18.0.0/28 198.18.0.16/28"},
		{"everything", IPv4, "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 198.18.0.0/15",
			"all private IPv4 networks are already in use"},
		{"the last network", IPv4, "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 198.18.0.0/16 198.19.0.0/17 198.19.128.0/18 " +
			"198.19.192.0/19 198.19.224.0/20 198.19.240.0/21 198.19.248.0/22 198.19.252.0/23 198.19.254.0/24 " +
			"198.19.255.0/25 198.19.255.128/26 198.19.255.192/27 198.19.255.224/28",
			"198.19.255.240/28; all private IPv4 networks are already in use"},
		{"IPv6 does not matter for IPv4", IPv4, "fd00::/8", "10.112.108.0/28 10.112.108.16/28"},
		{"default routes of a VPN", IPv4, "0.0.0.0/1 128.0.0.0/1 0.0.0.0/0", "10.112.108.0/28 10.112.108.16/28"},
		{"a network in a very large one", IPv4, "8.0.0.0/5 10.0.0.0/8", "172.16.0.0/28 172.16.0.16/28"},
		{"nothing in use", IPv6, "", "fd70:616c:6c69::/64 fd70:616c:6c69:1::/64"},
		{"slirp4netns", IPv6, "fd00::/64 " + preferred6, "fd00:0:0:1::/64 fd00:0:0:2::/64"},
		{"all private networks", IPv6, "fd00::/8", "2001:2::/64 2001:2:0:1::/64"},
		{"all private networks", IPv6, "fc00::/7", "fd70:616c:6c69::/64 fd70:616c:6c69:1::/64"}, // too large
		{"everything", IPv6, "fd00::/8 2001:2::/48", "all private IPv6 networks are already in use"},
	} {
		t.Run(fmt.Sprintf("IPv%d/%s", test.version, test.name), func(t *testing.T) {
			pool := NewPool(parsePrefixes(strings.Fields(test.used)...)...)
			var got []string
			separator := " "
			for range 2 {
				network, err := pool.Take(test.version)
				if err != nil {
					got, separator = append(got, err.Error()), "; "
					break
				}
				got = append(got, network.String())
			}
			if got := strings.Join(got, separator); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestLinkAddresses(t *testing.T) {
	for network, want := range map[string]string{
		"10.112.108.16/28": "10.112.108.17 10.112.108.18", "10.112.108.30/28": "10.112.108.17 10.112.108.18",
		"fd70:616c:6c69:1::/64": "fd70:616c:6c69:1::1 fd70:616c:6c69:1::2",
	} {
		prefix := netip.MustParsePrefix(network)
		if got := OuterAddress(prefix).String() + " " + InnerAddress(prefix).String(); got != want {
			t.Errorf("%s: got %s, want %s", network, got, want)
		}
	}
}

func TestHardwareAddr(t *testing.T) {
	const count = 100
	different := map[string]bool{}
	for range count {
		address := newHardwareAddr()
		if len(address) != 6 || address[0]&3 != 2 {
			t.Fatalf("%s is not a local address of a single interface", address)
		}
		different[address.String()] = true
	}
	if len(different) != count {
		t.Errorf("only %d of %d addresses are different", len(different), count)
	}
}

func TestRoutesThrough(t *testing.T) {
	route := func(destination, gateway string, index int) netlink.Route {
		r := netlink.Route{
			Dst: ipNet(netip.MustParsePrefix(destination)), Gw: net.ParseIP(gateway), LinkIndex: index, Type: unix.RTN_UNICAST,
			Priority: 100,
		}
		return r
	}
	multipath := route("30.0.0.0/8", "", 0)
	multipath.MultiPath = []*netlink.NexthopInfo{
		{LinkIndex: 6, Gw: net.ParseIP("192.0.2.1")}, {LinkIndex: 7, Gw: net.ParseIP("198.51.100.2"), Flags: int(netlink.FLAG_ONLINK) | unix.RTNH_F_LINKDOWN},
	}
	unreachable := route("40.0.0.0/8", "", 7)
	unreachable.Type = unix.RTN_UNREACHABLE
	otherVersion := route("50.0.0.0/8", "", 7) // An IPv4 network behind an IPv6 gateway
	otherVersion.Via = &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: net.ParseIP("fe80::1")}

	var got []string
	for _, r := range routesThrough([]netlink.Route{
		route("0.0.0.0/0", "192.0.2.1", 6), route("0.0.0.0/0", "198.51.100.1", 7), multipath, unreachable, otherVersion,
		route("198.51.100.0/24", "", 7),
	}, 7) {
		if r.MultiPath != nil || r.Priority != 100 || r.LinkIndex != 7 {
			t.Errorf("the route has been copied incorrectly: %+v", r)
		}
		gateway := r.Gw.String()
		if via, ok := r.Via.(*netlink.Via); ok {
			gateway = via.Addr.String()
		}
		got = append(got, fmt.Sprintf("%s via %s flags %d", r.Dst, gateway, r.Flags))
	}
	want := []string{
		"198.51.100.0/24 via <nil> flags 0", "0.0.0.0/0 via 198.51.100.1 flags 0",
		fmt.Sprintf("30.0.0.0/8 via 198.51.100.2 flags %d", int(netlink.FLAG_ONLINK)), "50.0.0.0/8 via fe80::1 flags 0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
