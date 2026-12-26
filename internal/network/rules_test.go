package network

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/nft"
)

// TestSetTable checks the rules that depend on the hop. The other ones are the same in all sessions.
func TestSetTable(t *testing.T) {
	networks := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/28"), netip.MustParsePrefix("fd00::/64")}
	server4, server6 := netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("fd00:1::2")
	const (
		dns4 = `iifname "next" udp dport 53 meta nfproto ipv4 dnat ip to 10.0.1.2:53`
		dns6 = `iifname "next" udp dport 53 meta nfproto ipv6 dnat ip6 to [fd00:1::2]:53`
	)
	for name, test := range map[string]struct {
		filter        Filter
		want, without []string
	}{
		"default": {
			want:    []string{`iifname "next" ip saddr 10.0.0.0/28 accept`, `iifname "next" ip6 saddr fd00::/64 accept`},
			without: []string{"dnat", "reject"},
		},
		"kill switch": {
			filter: Filter{KillSwitch: "previous", Restricted: both},
			want: []string{
				`iifname "next" oifname != "previous" ip saddr 10.0.0.0/28 accept`, `iifname "next" oifname != "previous" ip6 saddr fd00::/64 accept`,
				`iifname "next" oifname "previous" reject with icmpx no-route`,
			},
			without: []string{"dnat", `iifname "next" ip saddr`, `iifname "next" ip6 saddr`},
		},
		"kill switch for IPv6": {
			filter: Filter{KillSwitch: "previous", Restricted: ip6},
			want: []string{
				`iifname "next" ip saddr 10.0.0.0/28 accept`, `iifname "next" oifname != "previous" ip6 saddr fd00::/64 accept`,
				`iifname "next" oifname "previous" reject with icmpx no-route`,
			},
			without: []string{`iifname "next" ip6 saddr`},
		},
		"exceptions": {
			filter: Filter{KillSwitch: "previous", Restricted: both, Exceptions: []nft.Rule{{nft.ToPort(nft.UDP, 1), nft.Accept()}}},
			want:   []string{"udp dport 1 accept"},
		},
		"DNS server":  {filter: Filter{DNS: []netip.Addr{server4}}, want: []string{dns4}, without: []string{dns6}},
		"DNS servers": {filter: Filter{DNS: []netip.Addr{server4, server6}}, want: []string{dns4, dns6}},
	} {
		text := setTable("next", networks, test.filter).String()
		for _, want := range test.want {
			if !strings.Contains(text, "\t\t"+want+"\n") {
				t.Errorf("%s: the rule %q is missing:\n%s", name, want, text)
			}
		}
		for _, unwanted := range test.without {
			if strings.Contains(text, unwanted) {
				t.Errorf("%s: %q must not be a part of the rules:\n%s", name, unwanted, text)
			}
		}
	}
}
