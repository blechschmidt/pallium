package network

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

var ip4, ip6, both = []Version{IPv4}, []Version{IPv6}, []Version{IPv4, IPv6}

func TestReachOf(t *testing.T) {
	for name, test := range map[string]struct {
		networks []string
		want     Reach
	}{
		"nothing":                      {nil, Reach{}},
		"everything":                   {[]string{"::/0", "0.0.0.0/0"}, Reach{both, both}},
		"everything in two parts":      {[]string{"0.0.0.0/1", "128.0.0.0/1"}, Reach{ip4, ip4}},
		"only IPv6":                    {[]string{"::/0"}, Reach{ip6, ip6}},
		"private networks":             {[]string{"10.0.0.0/8", "fd00::/8"}, Reach{both, nil}},
		"a private network and IPv4":   {[]string{"fd00::/8", "0.0.0.0/0"}, Reach{both, ip4}},
		"a single address, no network": {[]string{"192.0.2.1/32"}, Reach{ip4, nil}},
	} {
		t.Run(name, func(t *testing.T) {
			var networks []netip.Prefix
			for _, network := range test.networks {
				networks = append(networks, netip.MustParsePrefix(network))
			}
			if got := ReachOf(networks); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestRestricted(t *testing.T) {
	for _, test := range []struct {
		name       string
		killSwitch bool
		reach      Reach
		want       []Version
	}{
		{"kill switch", true, Reach{both, both}, both},
		{"kill switch, some networks", true, Reach{Versions: ip4}, both},
		{"everything", false, Reach{both, both}, nil},
		{"some networks", false, Reach{Versions: both}, nil},
		{"only IPv4", false, Reach{ip4, ip4}, ip6},
		{"only IPv6", false, Reach{ip6, ip6}, ip4},
		{"a private network with IPv6", false, Reach{both, ip4}, ip6},
	} {
		if got := test.reach.Restricted(both, test.killSwitch); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
		if !slices.Equal(both, []Version{IPv4, IPv6}) {
			t.Fatalf("%s: the versions of the system have become %v", test.name, both)
		}
	}
	// There is nothing to restrict if the system does not support the version.
	if got := (Reach{ip4, ip4}).Restricted(ip4, false); len(got) > 0 {
		t.Errorf("got %v without IPv6", got)
	}
}
