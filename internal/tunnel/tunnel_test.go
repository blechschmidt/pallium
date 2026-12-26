package tunnel

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/blechschmidt/pallium/internal/network"
)

func TestRestricted(t *testing.T) {
	ip4, ip6 := []network.Version{network.IPv4}, []network.Version{network.IPv6}
	both := []network.Version{network.IPv4, network.IPv6}
	for _, test := range []struct {
		name       string
		killSwitch bool
		reach      network.Reach
		want       []network.Version
	}{
		{"kill switch", true, network.Reach{Versions: both, Internet: true}, both},
		{"kill switch, some networks", true, network.Reach{Versions: ip4}, both},
		{"everything", false, network.Reach{Versions: both, Internet: true}, nil},
		{"some networks", false, network.Reach{Versions: ip4}, nil},
		{"only IPv4", false, network.Reach{Versions: ip4, Internet: true}, ip6},
		{"only IPv6", false, network.Reach{Versions: ip6, Internet: true}, ip4},
	} {
		c := Config{Versions: both, KillSwitch: test.killSwitch}
		if got := c.restricted(test.reach); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
		if !slices.Equal(c.Versions, []network.Version{network.IPv4, network.IPv6}) {
			t.Fatalf("%s: the versions of the system have become %v", test.name, c.Versions)
		}
	}
	// There is no route to reject if the system does not support the version.
	if got := (Config{Versions: ip4}).restricted(network.Reach{Versions: ip4, Internet: true}); len(got) > 0 {
		t.Errorf("got %v without IPv6", got)
	}
}

func TestFindServer(t *testing.T) {
	ip4, ip6 := []network.Version{network.IPv4}, []network.Version{network.IPv6}
	both := []network.Version{network.IPv4, network.IPv6}
	for _, test := range []struct {
		name   string
		uplink Uplink
		host   string
		want   string // the address or the error
	}{
		{"address", Uplink{Provided: ip4, Available: ip4}, "192.0.2.1", "192.0.2.1"},
		{"IPv6 address", Uplink{Provided: both, Available: both}, "2001:db8::1", "2001:db8::1"},
		{"other version", Uplink{Provided: ip4, Available: ip4}, "2001:db8::1",
			"cannot connect to 2001:db8::1, because the previous hop does not support IPv6"},
		{"other version", Uplink{Provided: ip6, Available: ip6}, "192.0.2.1",
			"cannot connect to 192.0.2.1, because the previous hop does not support IPv4"},
		{"name without DNS servers", Uplink{Provided: both, Available: both}, "vpn.example.org",
			`cannot look up the name vpn.example.org, because there is no DNS server. Set one with the property "dns" of the previous hop`},
	} {
		got, err := Config{Via: "the previous hop", Uplink: test.uplink}.findServer(t.Context(), test.host)
		if err != nil {
			if got.IsValid() || err.Error() != test.want {
				t.Errorf("%s: got the address %v and the error %q, want %q", test.name, got, err, test.want)
			}
		} else if got != netip.MustParseAddr(test.want) {
			t.Errorf("%s: got %v, want %s", test.name, got, test.want)
		}
	}
}
