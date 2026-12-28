package integration

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/nft"
)

// TestNftRules checks that the kernel gets the rules that pallium intends. The program nft, which pallium itself does
// not need, displays them.
func TestNftRules(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	set := createSet(t, netns.Config{})
	do := func(t *testing.T, f func() error) {
		t.Helper()
		if err := set.Do(f); err != nil {
			t.Fatal(err)
		}
	}
	list := func(t *testing.T, what string) string {
		t.Helper()
		return shell(t, set.Start, "nft list "+what)
	}
	one := func(e ...nft.Expr) nft.Rule { return e }

	t.Run("table_lifecycle", func(t *testing.T) {
		table := nft.Table{Name: "pallium-test", Chains: []nft.Chain{{Name: "forward", Hook: nft.Forward, Rules: []nft.Rule{
			one(nft.In("first"), nft.Drop()),
		}}}}
		do(t, table.Load)
		expectSameRules(t, list(t, "ruleset"), table.String())
		// A new table replaces the old one.
		table.Chains = []nft.Chain{{Name: "output", Hook: nft.Output, Rules: []nft.Rule{one(nft.Out("second"), nft.Accept())}}}
		do(t, table.Load)
		expectSameRules(t, list(t, "ruleset"), table.String())
		for range 2 { // It is not an error if the table does not exist.
			do(t, func() error { return nft.Delete(table.Name) })
			expectSameRules(t, list(t, "ruleset"), "")
		}
	})

	t.Run("expressions", func(t *testing.T) {
		reserved := nft.Set{Name: "networks4", Networks: prefixes(
			"0.0.0.0/8", "10.0.0.0/8", "11.0.0.0/8", "192.0.2.1/32", "192.0.2.0/24", "240.0.0.0/4", "255.255.255.255/32")}
		everything := nft.Set{Name: "all4", Networks: prefixes("0.0.0.0/0", "10.0.0.0/8")}
		reserved6 := nft.Set{Name: "networks6", Networks: prefixes("::1/128", "2001:db8::/32", "fe80::/10", "ff00::/8")}
		// nft displays the elements of such a set in an arbitrary order.
		connections := nft.Set{Name: "connections4", Connections: []nft.Connection{
			{LocalPort: 22, Remote: netip.MustParseAddrPort("192.0.2.7:51234")},
		}}
		connections6 := nft.Set{Name: "connections6", Connections: []nft.Connection{
			{LocalPort: 443, Remote: netip.MustParseAddrPort("[2001:db8::7]:1024")},
		}}
		table := nft.Table{
			Name: "pallium-test",
			Sets: []nft.Set{reserved, everything, reserved6, connections, connections6},
			Chains: []nft.Chain{
				{Name: "forward", Hook: nft.Forward, Drop: true, Rules: []nft.Rule{
					one(nft.In("eth0"), nft.Out("a-15-bytes-long"), nft.Accept()),
					one(nft.NotOut("tun0"), nft.Counter(), nft.Drop()),
					one(nft.In("eth0"), nft.Reject()),
					one(nft.InState(nft.Established|nft.Related), nft.Accept()),
					one(nft.InState(nft.Established|nft.Related|nft.Untracked), nft.Accept()),
					one(nft.From(prefixes("10.0.0.16/28")[0]), nft.Accept()),
					one(nft.From(prefixes("fd00::/64")[0]), nft.Accept()),
					one(nft.From(prefixes("fd00::7/128")[0]), nft.Accept()),
					one(nft.To(prefixes("192.0.2.7/32")[0]), nft.ToPort(nft.UDP, 53), nft.Accept()),
					one(nft.To(prefixes("2001:db8:1200::/39")[0]), nft.ToPort(nft.TCP, 65535), nft.Accept()),
				}},
				{Name: "output", Hook: nft.Output, Rules: []nft.Rule{one(nft.Return())}},
				{Name: "reroute", Hook: nft.Reroute, Rules: []nft.Rule{
					one(nft.Marked(), nft.Return()),
					one(nft.IsReply(), nft.Return()),
					one(nft.OfConnection(nft.TCP, connections), nft.Return()),
					one(nft.OfConnection(nft.UDP, connections6), nft.Return()),
					one(nft.NotOf(nft.TCP), nft.Return()),
					one(nft.NotOpening(), nft.IsReply(), nft.Return()),
					one(nft.NeighborDiscovery(), nft.Return()),
					one(nft.ToSet(reserved), nft.Return()),
					one(nft.ToSet(reserved6), nft.Return()),
					one(nft.ToSet(everything), nft.SetMark(0x706c6d)),
				}},
				{Name: "first", Hook: nft.Raw, Rules: []nft.Rule{one(nft.In("eth0"), nft.To(prefixes("127.0.0.0/8")[0]), nft.Drop())}},
				{Name: "arrival", Hook: nft.Arrival, Rules: []nft.Rule{one(nft.In("eth0"), nft.ToHost(), nft.SetMark(1))}},
				{Name: "prerouting", Hook: nft.DestinationNAT, Rules: []nft.Rule{
					one(nft.ToPort(nft.UDP, 53), nft.DNAT(netip.MustParseAddrPort("10.0.0.2:1053"))),
					one(nft.ToPort(nft.TCP, 80), nft.DNAT(netip.MustParseAddrPort("[fd00::2]:8080"))),
				}},
				{Name: "postrouting", Hook: nft.SourceNAT, Rules: []nft.Rule{one(nft.Out("eth0"), nft.Masquerade())}},
			},
		}
		do(t, table.Load)
		expectSameRules(t, list(t, "table inet pallium-test"), table.String())
	})

	t.Run("mixed_versions", func(t *testing.T) {
		before := list(t, "ruleset")
		for _, mixed := range []nft.Set{
			{Name: "test", Networks: prefixes("10.0.0.0/8", "fd00::/8")},
			{Name: "test", Connections: []nft.Connection{
				{LocalPort: 1, Remote: netip.MustParseAddrPort("[fd00::1]:2")}, {LocalPort: 1, Remote: netip.MustParseAddrPort("10.0.0.1:2")},
			}},
		} {
			err := set.Do(nft.Table{Name: "pallium-test", Sets: []nft.Set{mixed}}.Load)
			want := "cannot load the nftables table pallium-test: set test: the elements belong to different IP versions"
			if err == nil || err.Error() != want {
				t.Errorf("got the error %v, want %q", err, want)
			}
		}
		expectSameRules(t, list(t, "ruleset"), before)
	})

	t.Run("many_rules_and_networks", func(t *testing.T) {
		table := nft.Table{Name: "pallium-test", Sets: []nft.Set{{Name: "many"}, {Name: "many6"}}}
		for i := range 3000 {
			table.Sets[0].Networks = append(table.Sets[0].Networks,
				netip.PrefixFrom(netip.AddrFrom4([4]byte{20, byte(i >> 8), byte(i), 0}), 24))
			table.Sets[1].Networks = append(table.Sets[1].Networks,
				netip.MustParsePrefix(fmt.Sprintf("2a00:%x::/32", i)))
		}
		var rules []nft.Rule
		for i := range 300 {
			rules = append(rules, one(nft.ToPort(nft.TCP, uint16(i+1)), nft.Accept()))
		}
		table.Chains = []nft.Chain{{Name: "forward", Hook: nft.Forward, Rules: rules}}
		do(t, table.Load)
		expectSameRules(t, list(t, "table inet pallium-test"), table.String())
	})
}

func prefixes(texts ...string) []netip.Prefix {
	result := make([]netip.Prefix, len(texts))
	for i, text := range texts {
		result[i] = netip.MustParsePrefix(text)
	}
	return result
}

// expectSameRules compares two rulesets in the syntax of nft, no matter how they are divided into lines.
func expectSameRules(t *testing.T, got, want string) {
	t.Helper()
	got, want = strings.Join(strings.Fields(got), " "), strings.Join(strings.Fields(want), " ")
	if got == want {
		return
	}
	// Only the part that differs, because rulesets can be long
	start := 0
	for start < min(len(got), len(want)) && got[start] == want[start] {
		start++
	}
	start = max(0, start-100)
	excerpt := func(text string) string { return text[min(start, len(text)):min(start+400, len(text))] }
	t.Errorf("the rules are\n…%s…\ninstead of\n…%s…", excerpt(got), excerpt(want))
}
