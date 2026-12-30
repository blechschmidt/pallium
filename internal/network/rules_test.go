package network

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/nft"
)

// TestBridgeTable checks which packets of the host use the bridge. The order of the rules matters.
func TestBridgeTable(t *testing.T) {
	const mark = 0x706c6d
	connection := func(port uint16, remote string) nft.Connection {
		return nft.Connection{LocalPort: port, Remote: netip.MustParseAddrPort(remote)}
	}
	existing := []connections{
		{
			protocol: nft.TCP, incoming: []nft.Connection{connection(22, "9.9.9.9:50000"), connection(22, "192.168.1.7:50000")},
			outgoing: []nft.Connection{connection(40000, "9.9.9.9:443"), connection(40001, "192.168.1.7:443"), connection(40002, "[2620:fe::9]:443"), connection(40003, "[fd00::7]:443")},
		},
		{protocol: nft.UDP, outgoing: []nft.Connection{connection(40000, "9.9.9.9:443")}},
	}
	const (
		beginning = "meta mark != 0x00000000 return\nicmpv6 type 133-137 return\n"
		replies   = "meta l4proto != tcp ct direction reply return\ntcp flags != syn / syn,ack ct direction reply return\n"
		reserved  = "ip daddr @reserved4 return\nip6 daddr @reserved6 return\n"
		routes4   = "ip daddr @routes4 meta mark set 0x00706c6d\n"
		routes6   = "ip6 daddr @routes6 meta mark set 0x00706c6d\n"
	)
	for name, test := range map[string]struct {
		bridge   Bridge
		existing []connections
		want     string
		sets     map[string][]nft.Connection
	}{
		"no routes": {bridge: Bridge{}, existing: existing},
		"no connections": {
			bridge: Bridge{Routes: DefaultRoutes(both), ReservedBypass: true}, want: beginning + replies + reserved + routes4 + routes6,
		},
		"everything": {
			bridge: Bridge{Routes: DefaultRoutes(both), ReservedBypass: true}, existing: existing,
			// The direction that the kernel assumes for connections that are older than the rules does not matter.
			want: beginning + `tcp sport . ip daddr . tcp dport @outgoing_tcp4 meta mark set 0x00706c6d
tcp sport . ip6 daddr . tcp dport @outgoing_tcp6 meta mark set 0x00706c6d
tcp sport . ip daddr . tcp dport @incoming_tcp4 return
udp sport . ip daddr . udp dport @outgoing_udp4 meta mark set 0x00706c6d
` + replies + reserved + routes4 + routes6,
			sets: map[string][]nft.Connection{
				"outgoing_tcp4": existing[0].outgoing[:1], "outgoing_tcp6": existing[0].outgoing[2:3], "incoming_tcp4": existing[0].incoming, "outgoing_udp4": existing[1].outgoing,
			},
		},
		"without the bypass": {
			bridge: Bridge{Routes: DefaultRoutes(ip4)}, existing: existing[:1],
			want: beginning + `tcp sport . ip daddr . tcp dport @outgoing_tcp4 meta mark set 0x00706c6d
tcp sport . ip daddr . tcp dport @incoming_tcp4 return
` + replies + routes4,
			sets: map[string][]nft.Connection{"outgoing_tcp4": existing[0].outgoing[:2], "incoming_tcp4": existing[0].incoming},
		},
	} {
		test.bridge.Name = "bridge"
		table := test.bridge.table(nil, test.existing, mark)
		var rules strings.Builder
		for _, chain := range table.Chains {
			if chain.Name == "output" {
				for _, rule := range chain.Rules {
					rules.WriteString(rule.String() + "\n")
				}
			}
		}
		if got := rules.String(); got != test.want {
			t.Errorf("%s: got the rules\n%s\nwant\n%s", name, got, test.want)
		}
		sets := make(map[string][]nft.Connection)
		for _, set := range table.Sets {
			if set.Connections != nil {
				sets[set.Name] = set.Connections
			}
		}
		if len(sets)+len(test.sets) > 0 && !reflect.DeepEqual(sets, test.sets) {
			t.Errorf("%s: got the connections %v, want %v", name, sets, test.sets)
		}
	}
}

func TestLeadsTo(t *testing.T) {
	addresses := []string{"9.9.9.9", "10.0.0.1", "192.168.1.1", "2620:fe::9", "fd00::1", "fe80::1"}
	for name, test := range map[string]struct {
		bridge Bridge
		want   []string
	}{
		"no routes":           {},
		"everything":          {Bridge{Routes: DefaultRoutes(both), ReservedBypass: true}, []string{"9.9.9.9", "2620:fe::9"}},
		"without the bypass":  {Bridge{Routes: DefaultRoutes(both)}, addresses},
		"one version":         {Bridge{Routes: DefaultRoutes(ip4), ReservedBypass: true}, []string{"9.9.9.9"}},
		"part of the network": {Bridge{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/30")}}, []string{"10.0.0.1"}},
	} {
		var got []string
		for _, address := range addresses {
			if test.bridge.LeadsTo(netip.MustParseAddr(address)) {
				got = append(got, address)
			}
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: the bridge leads to %v, want %v", name, got, test.want)
		}
	}
}

func TestIsReserved(t *testing.T) {
	for network, want := range map[string]bool{
		"10.0.0.0/8": true, "10.1.2.0/24": true, "192.168.1.1/32": true, "fd00::/8": true, "fe80::/64": true,
		"10.0.0.0/7": false, "0.0.0.0/0": false, "9.9.9.9/32": false, "::/0": false, "2620:fe::/48": false,
	} {
		if got := IsReserved(netip.MustParsePrefix(network)); got != want {
			t.Errorf("%s: got %t, want %t", network, got, want)
		}
	}
}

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
