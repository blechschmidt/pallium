package session

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/blechschmidt/pallium/internal/network"
)

func TestBypass(t *testing.T) {
	both := []network.Version{network.IPv4, network.IPv6}
	addresses := func(texts ...string) []netip.Addr {
		result := make([]netip.Addr, len(texts))
		for i, text := range texts {
			result[i] = netip.MustParseAddr(text)
		}
		return result
	}
	servers := addresses("127.0.0.53", "192.168.1.1", "9.9.9.9", "::", "fe80::1", "2620:fe::9")
	for name, test := range map[string]struct {
		bridge   network.Bridge
		versions []network.Version
		servers  []netip.Addr
	}{
		"no routes":     {bridge: network.Bridge{Versions: both, ReservedBypass: true}},
		"some networks": {bridge: network.Bridge{Versions: both, ReservedBypass: true, Routes: []netip.Prefix{netip.MustParsePrefix("9.9.9.0/24")}}},
		"everything": {
			bridge:  network.Bridge{Versions: both, ReservedBypass: true, Routes: network.DefaultRoutes(both)},
			servers: addresses("192.168.1.1", "fe80::1"),
		},
		"everything without exceptions": {
			bridge: network.Bridge{Versions: both, Routes: network.DefaultRoutes(both)}, servers: []netip.Addr{},
		},
		"IPv4": {
			bridge:   network.Bridge{Versions: both, ReservedBypass: true, Routes: network.DefaultRoutes(both[:1])},
			versions: both[1:], servers: addresses("192.168.1.1", "fe80::1", "2620:fe::9"),
		},
		"IPv6 with two routes": {
			bridge: network.Bridge{
				Versions: both, ReservedBypass: true, Routes: []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")},
			},
			versions: both[:1], servers: addresses("192.168.1.1", "9.9.9.9", "fe80::1"),
		},
		"system without IPv6": {
			bridge:  network.Bridge{Versions: both[:1], ReservedBypass: true, Routes: network.DefaultRoutes(both[:1])},
			servers: addresses("192.168.1.1", "fe80::1", "2620:fe::9"),
		},
	} {
		versions, bypassing := bypass(test.bridge, servers)
		if !reflect.DeepEqual(versions, test.versions) || !reflect.DeepEqual(bypassing, test.servers) {
			t.Errorf("%s: got %v and %v, want %v and %v", name, versions, bypassing, test.versions, test.servers)
		}
	}
}
