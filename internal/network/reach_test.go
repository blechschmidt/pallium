package network

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestReachOf(t *testing.T) {
	for name, test := range map[string]struct {
		networks []string
		want     Reach
	}{
		"nothing":                      {nil, Reach{}},
		"everything":                   {[]string{"::/0", "0.0.0.0/0"}, Reach{[]Version{IPv4, IPv6}, true}},
		"everything in two parts":      {[]string{"0.0.0.0/1", "128.0.0.0/1"}, Reach{[]Version{IPv4}, true}},
		"only IPv6":                    {[]string{"::/0"}, Reach{[]Version{IPv6}, true}},
		"private networks":             {[]string{"10.0.0.0/8", "fd00::/8"}, Reach{[]Version{IPv4, IPv6}, false}},
		"a private network and IPv4":   {[]string{"fd00::/8", "0.0.0.0/0"}, Reach{[]Version{IPv4, IPv6}, true}},
		"a single address, no network": {[]string{"192.0.2.1/32"}, Reach{[]Version{IPv4}, false}},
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
