package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/network"
)

func TestReserved(t *testing.T) {
	directory := t.TempDir()
	path := func(name, content string) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
	wireGuard := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.1.2.3/24, fd01::3\nDNS = 10.1.9.9\n" +
		"[Peer]\nPublicKey = " + key + "\nAllowedIPs = 0.0.0.0/0, fd00::1/8\nEndpoint = 172.16.0.1:51820\n" +
		"[Peer]\nPublicKey = " + key + "\nAllowedIPs = 10.9.0.0/16\nEndpoint = vpn.example.org:51820\n"
	openVPN := "client\nremote 10.0.0.1\n<connection>\nremote fd00::1 1194 udp\n</connection>\nremote vpn.example.org\nroute 10.2.0.0 255.255.0.0\n"
	for name, test := range map[string]struct {
		hop  hops.Hop
		want string
	}{
		"WireGuard": {&hops.WireGuard{Config: path("wg0.conf", wireGuard)},
			"[10.1.2.0/24 fd01::3/128 10.1.9.9/32 0.0.0.0/0 fd00::/8 172.16.0.1/32 10.9.0.0/16]"},
		"invalid WireGuard":  {&hops.WireGuard{Config: path("invalid.conf", "[Interface]")}, "[]"},
		"missing WireGuard":  {&hops.WireGuard{Config: directory + "/missing"}, "[]"},
		"OpenVPN":            {&hops.OpenVPN{Config: path("client.ovpn", openVPN)}, "[10.0.0.1/32 fd00::1/128]"},
		"missing OpenVPN":    {&hops.OpenVPN{Config: directory + "/missing"}, "[]"},
		"Tor":                {&hops.Tor{}, "[10.123.0.0/16]"},
		"Tor without onions": {&hops.Tor{DisableOnionSupport: true}, "[]"},
		"dummy":              {&hops.Dummy{}, "[]"},
	} {
		if got := fmt.Sprint(Reserved(test.hop)); got != test.want {
			t.Errorf("%s: got the networks %s, want %s", name, got, test.want)
		}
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

// TestUplinkServers checks that later servers of the previous hop do not look like those that a script has added.
func TestUplinkServers(t *testing.T) {
	addresses := func(texts ...string) []netip.Addr {
		var result []netip.Addr
		for _, text := range texts {
			result = append(result, netip.MustParseAddr(text))
		}
		return result
	}
	initial := addresses("192.0.2.1")
	var change func(servers ...netip.Addr) error
	uplink, err := Config{Uplink: Uplink{DNS: initial, FollowServers: func(prepare func(servers ...netip.Addr) error) error {
		change = prepare
		return nil
	}}}.knowUplinkServers()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := change(addresses("192.0.2.2", "192.0.2.1")...); err != nil {
			t.Error(err)
		}
	}
	if want := addresses("192.0.2.1", "192.0.2.2"); !slices.Equal(uplink.servers, want) {
		t.Errorf("got the servers %v, want %v", uplink.servers, want)
	}
	given := addresses("192.0.2.2", "192.0.2.3", "192.0.2.1", "2001:db8::1")
	if got, want := uplink.others(given), addresses("192.0.2.3", "2001:db8::1"); !slices.Equal(got, want) {
		t.Errorf("got the other servers %v, want %v", got, want)
	}
	if !slices.Equal(initial, addresses("192.0.2.1")) || given[0] != addresses("192.0.2.2")[0] {
		t.Error("the arguments have changed")
	}
}

func TestFollowServers(t *testing.T) {
	first := Servers{DNS: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	second := Servers{DNS: []netip.Addr{netip.MustParseAddr("192.0.2.2")}}
	withDomain := Servers{DNS: second.DNS, ResolvConf: []byte("search example.org\nnameserver 192.0.2.2\n")}
	looks := []Servers{first, {}, second, second, withDomain, {ResolvConf: withDomain.ResolvConf}, withDomain, first}
	broken := 2 // the number of the look that fails
	next := 0
	var got []Servers
	Config{ChangeServers: func(servers Servers) { got = append(got, servers) }}.followServers(first,
		func() bool { return next <= len(looks) },
		func(context.Context) (Servers, error) {
			number := next
			next++
			switch {
			case number == broken:
				return withDomain, errors.New("this has not worked")
			case number > broken:
				number--
			}
			return looks[number], nil
		})
	if want := []Servers{second, withDomain, first}; !reflect.DeepEqual(got, want) {
		t.Errorf("got the changes %v, want %v", got, want)
	}
	if next != len(looks)+1 {
		t.Errorf("there have been %d looks, want %d", next, len(looks)+1)
	}
}
