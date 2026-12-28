package session

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/tunnel"
)

func TestMain(m *testing.M) {
	reexec.Init()
	os.Exit(m.Run())
}

func parse(t *testing.T, document string) config.Config {
	t.Helper()
	profile, err := config.Parse([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	return profile.Config
}

func TestCheckSupport(t *testing.T) {
	const network = `{"network": {"bridge": {"dhcp": true}, "outbound_interface": "eth0", "routes": ["10.0.0.0/8"]}}`
	for name, test := range map[string]struct {
		document string
		root     bool
		want     []string
	}{
		"empty": {document: `{}`},
		"supported": {document: `{"network": {"chain": [{"type": "dummy", "dns": ["1.1.1.1"]}], "kill_switch": false},
			"sandbox": {"hostname": "a", "workdir": "/"}, "run": {"command": "true", "quiet": true}}`},
		"network with root privileges":    {document: network, root: true},
		"network without root privileges": {document: network, want: []string{"network.bridge: requires root privileges"}},
		"embedded network stack": {
			document: `{"network": {"bridge": {}, "outbound_interface": "eth0", "force_slirp": true, "slirp_backend": "embedded"}}`, root: true,
		},
		"routes without effect": {
			document: `{"network": {"bridge": {"routes": ["0.0.0.0/0", "10.1.0.0/16", "10.0.0.0/7", "fd00::/8"]}}}`, root: true,
			want: []string{
				`network.bridge.routes[1]: 10.1.0.0/16 is private or reserved, so it does not use the bridge unless "reserved_bypass" is false`,
				`network.bridge.routes[3]: fd00::/8 is private or reserved, so it does not use the bridge unless "reserved_bypass" is false`,
			},
		},
		"routes to private networks": {
			document: `{"network": {"bridge": {"routes": ["10.1.0.0/16"], "reserved_bypass": false}}}`, root: true,
		},
		"external network stack": {
			document: `{"network": {"bridge": {}, "outbound_interface": "eth0", "force_slirp": true, "slirp_backend": "external"}}`, root: true,
			want: []string{
				`network.outbound_interface: requires the embedded network stack, not "external"`,
				`network.bridge: requires the embedded network stack, not "external"`,
			},
		},
		"external network stack without root privileges": {
			document: `{"network": {"outbound_interface": "eth0", "slirp_backend": "slirp4netns"}}`,
			want:     []string{`network.outbound_interface: requires the embedded network stack, not "slirp4netns"`},
		},
		"unused external network stack": {
			document: `{"network": {"bridge": {}, "outbound_interface": "eth0", "slirp_backend": "external"}}`, root: true,
		},
		"chain": {
			document: `{"chain": [{"type": "dummy", "dns": ["1.1.1.1", "tcp://1.1.1.1"]}, {"type": "socks", "address": "192.0.2.1"},
				{"type": "http", "address": "192.0.2.1"}, {"type": "ssh", "destination": "a"}, {"type": "tor"},
				{"type": "wireguard", "config": "/a"}, {"type": "openvpn", "config": "/a"}, {"type": "script", "path": "a"}]}`,
		},
		"PPP": {document: `{"chain": [{"type": "ppp"}, {"type": "tor"}]}`, root: true},
		"PPP without root privileges": {
			document: `{"chain": [{"type": "ppp"}]}`, want: []string{"network.chain[0]: a PPP hop requires root privileges"},
		},
		"PPP after another hop": {
			document: `{"chain": [{"type": "dummy"}, {"type": "ppp"}, {"type": "ppp"}]}`, root: true,
			want: []string{
				"network.chain[1]: a PPP hop must be the first hop of a chain", "network.chain[2]: a PPP hop must be the first hop of a chain",
			},
		},
		"port forwarding": {document: `{"network": {"port_forwarding": {"local": ["tcp://127.0.0.1:1:127.0.0.1:2"]}}}`},
		"sandbox":         {document: `{"sandbox": {"virtuser": "a", "paths": {}, "unpriv_user_ns": false}}`},
		"real user":       {document: `{"sandbox": {"user": "nobody", "virtuser": "a"}}`, root: true},
		"real user without root privileges": {
			document: `{"sandbox": {"user": "nobody"}}`, want: []string{"sandbox.user: requires root privileges"},
		},
		"desktop": {document: `{"sandbox": {"gui": true, "audio": true}}`},
	} {
		t.Run(name, func(t *testing.T) {
			got := ""
			if err := checkSupport(parse(t, test.document), test.root); err != nil {
				got = err.Error()
			}
			if want := strings.Join(test.want, "\n"); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestPlan checks that the supervisor gets the same configuration as the front end.
func TestPlan(t *testing.T) {
	c := parse(t, `{
		"network": {
			"chain": [{"type": "socks", "address": "192.0.2.1", "dns": [], "quiet": false}, {"type": "dummy"}],
			"bridge": {"name": "br", "dhcp": true, "routes": ["0.0.0.0/0"], "eth_bridge": {"devices": ["eth0"]}, "reserved_bypass": false},
			"routes": [], "kill_switch": false, "outbound_interface": "eth0", "port_forwarding": {"local": ["tcp://127.0.0.1:1:127.0.0.1:2"]}
		},
		"sandbox": {"virtuser": "a", "paths": {"bind": [["/a", "/b"]]}, "gui": true, "workdir": "ü", "hostname": "h"},
		"run": {"command": ["a", "b"], "quiet": true}
	}`)
	p, err := newPlan(c)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := hops.Unmarshal(p.Chain)
	if err != nil {
		t.Fatal(err)
	}
	p.Config.Network.Chain = chain
	if !reflect.DeepEqual(p.Config, c) {
		t.Errorf("got %+v, want %+v", p.Config, c)
	}
	if len(c.Network.Chain) != 2 {
		t.Error("the configuration of the profile has been changed")
	}
	c.Sandbox.Workdir = "\xff"
	if _, err := newPlan(c); err == nil || err.Error() != "the profile contains text that is not valid UTF-8" {
		t.Errorf("got the error %v for text that would change", err)
	}
	if _, err := newPlan(config.Config{Network: config.Network{Chain: []hops.Hop{&hops.SSH{Destination: "\xff"}}}}); err == nil {
		t.Error("no error for a hop that would change")
	}
}

func TestPrivateDirectories(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", "")
	dirs, err := config.FindDirs()
	if err != nil {
		t.Fatal(err)
	}
	const unknown = 1<<31 - 5 // without a home directory
	got := privateDirectories(dirs, 0, os.Getuid(), 0, unknown)
	for _, want := range append(dirs.Private(), "/etc/pallium", "/var/cache/pallium") {
		if !slices.Contains(got, want) {
			t.Errorf("got the directories %q without %s", got, want)
		}
	}
	if sorted := slices.Compact(slices.Sorted(slices.Values(got))); !slices.Equal(got, sorted) {
		t.Errorf("the directories %q are not sorted, or some of them are there several times", got)
	}
}

func TestCreatePrivateDirectories(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", "")
	if os.Getuid() == 0 { // The programs run as another user, who has no home directory and must not get one.
		nobody, err := user.Lookup("nobody")
		if err != nil {
			t.Fatal(err)
		}
		account, err := sandbox.FindAccount(config.Sandbox{User: nobody.Username})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(nobody.HomeDir); err == nil {
			t.Skip(nobody.HomeDir, "exists")
		}
		if err := createPrivateDirectories(config.Dirs{}, account); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("got the error %v", err)
		}
		if _, err := os.Stat(nobody.HomeDir); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s exists: %v", nobody.HomeDir, err)
		}
		return
	}
	dirs, err := config.FindDirs()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // The second time, they already exist.
		if err := createPrivateDirectories(dirs, sandbox.Account{}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{".config/pallium", ".cache/pallium"} {
			if info, err := os.Stat(filepath.Join(home, name)); err != nil || info.Mode() != fs.ModeDir|0o700 {
				t.Errorf("%s: got (%v, %v)", name, info, err)
			}
		}
	}
}

func TestCompleteChain(t *testing.T) {
	dns := []hops.DNSServer{{Address: netip.MustParseAddrPort("1.1.1.1:53")}}
	dummy, withDNS, socks := &hops.Dummy{}, &hops.Dummy{Options: hops.Options{DNS: dns}}, &hops.SOCKS{}
	for name, test := range map[string]struct{ chain, want []hops.Hop }{
		"empty":                  {nil, []hops.Hop{&hops.Dummy{}}},
		"dummy":                  {[]hops.Hop{dummy}, []hops.Hop{dummy}},
		"dummy with DNS servers": {[]hops.Hop{withDNS}, []hops.Hop{withDNS, &hops.Dummy{}}},
		"dummy before":           {[]hops.Hop{withDNS, dummy}, []hops.Hop{withDNS, dummy}},
		"another hop":            {[]hops.Hop{dummy, socks}, []hops.Hop{dummy, socks, &hops.Dummy{}}},
		"dummy without any DNS server": {
			[]hops.Hop{&hops.Dummy{Options: hops.Options{DNS: []hops.DNSServer{}}}},
			[]hops.Hop{&hops.Dummy{Options: hops.Options{DNS: []hops.DNSServer{}}}, &hops.Dummy{}},
		},
	} {
		before := len(test.chain)
		if got := completeChain(test.chain); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %d hops, want %d", name, len(got), len(test.want))
		}
		if len(test.chain) != before {
			t.Errorf("%s: the chain of the profile has been changed", name)
		}
	}
}

func TestRoutes(t *testing.T) {
	both, onlyIPv4 := []network.Version{network.IPv4, network.IPv6}, []network.Version{network.IPv4}
	networks := func(texts ...string) []netip.Prefix {
		result := []netip.Prefix{}
		for _, text := range texts {
			result = append(result, netip.MustParsePrefix(text))
		}
		return result
	}
	proxyWith := func(address string) hops.Hop {
		return &hops.SOCKS{Proxy: hops.Proxy{Address: netip.MustParseAddrPort(address)}}
	}
	dummy, ipv4Proxy, ipv6Proxy := &hops.Dummy{}, proxyWith("192.0.2.1:1080"), proxyWith("[2001:db8::1]:1080")
	for name, test := range map[string]struct {
		hops         []hops.Hop
		index        int
		provided     []network.Version // both if it is nil
		available    []network.Version // the same as provided if it is nil
		restricted   []netip.Prefix
		noKillSwitch bool
		want         []netip.Prefix
		wantErr      string
	}{
		"dummy":     {hops: []hops.Hop{dummy}, want: networks("0.0.0.0/0", "::/0")},
		"only IPv4": {hops: []hops.Hop{dummy}, provided: onlyIPv4, want: networks("0.0.0.0/0")},
		// The host has no access to the internet with IPv6, but maybe to other networks.
		"no route to the internet": {hops: []hops.Hop{dummy}, available: onlyIPv4, want: networks("0.0.0.0/0")},
		"restricted": {
			hops: []hops.Hop{dummy}, restricted: networks("10.0.0.0/8", "2001:db8::/32"), want: networks("10.0.0.0/8", "2001:db8::/32"),
		},
		"restricted, no route to the internet": {
			hops: []hops.Hop{dummy}, available: onlyIPv4, restricted: networks("2001:db8::/32"), want: networks("2001:db8::/32"),
		},
		"restricted, only IPv4": {
			hops: []hops.Hop{dummy}, provided: onlyIPv4, restricted: networks("10.0.0.0/8", "2001:db8::/32"), want: networks("10.0.0.0/8"),
		},
		"no route":                        {hops: []hops.Hop{dummy}, restricted: networks(), want: networks()},
		"only the programs of the user":   {hops: []hops.Hop{dummy, dummy}, restricted: networks(), want: networks("0.0.0.0/0", "::/0")},
		"proxy":                           {hops: []hops.Hop{ipv4Proxy, dummy}, want: networks("192.0.2.1/32")},
		"proxy, IPv6":                     {hops: []hops.Hop{ipv6Proxy, dummy}, want: networks("2001:db8::1/128")},
		"proxy, no route to the internet": {hops: []hops.Hop{ipv6Proxy, dummy}, available: onlyIPv4, want: networks("2001:db8::1/128")},
		"second proxy":                    {hops: []hops.Hop{ipv4Proxy, ipv6Proxy, dummy}, index: 1, want: networks("2001:db8::1/128")},
		"no kill switch":                  {hops: []hops.Hop{ipv4Proxy, dummy}, noKillSwitch: true, want: networks("0.0.0.0/0", "::/0")},
		"no kill switch, no route to the internet": {
			hops: []hops.Hop{ipv6Proxy, dummy}, available: onlyIPv4, noKillSwitch: true, want: networks("0.0.0.0/0", "2001:db8::1/128"),
		},
		"proxy with another IP version": {
			hops: []hops.Hop{dummy, ipv6Proxy, dummy}, index: 1, provided: onlyIPv4,
			wantErr: "cannot connect to 2001:db8::1, because the previous hop does not support IPv6",
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := &chain{hops: test.hops, provided: test.provided, available: test.available}
			if c.provided == nil {
				c.provided = both
			}
			if c.available == nil {
				c.available = c.provided
			}
			c.Config.Network.Routes, c.Config.Network.DisableKillSwitch = test.restricted, test.noKillSwitch
			got, err := c.routes(test.index)
			gotErr := ""
			if err != nil {
				gotErr = err.Error()
			}
			if gotErr != test.wantErr || !slices.Equal(got, test.want) {
				t.Errorf("got %v and the error %q, want %v and the error %q", got, gotErr, test.want, test.wantErr)
			}
		})
	}
}

// TestReservedAddresses checks that no link of a session can hide an address that its hops need.
func TestReservedAddresses(t *testing.T) {
	for document, want := range map[string]string{
		`{}`: "[]",
		`{"chain": [{"type": "socks", "address": "192.0.2.1"}, {"type": "http", "address": "[2001:db8::1]:80"}]}`:                 "[192.0.2.1/32 2001:db8::1/128]",
		`{"chain": [{"type": "dummy", "dns": ["192.0.2.2", "tcp://[2001:db8::2]:5353"]}, {"type": "tor", "dns": ["192.0.2.3"]}]}`: "[192.0.2.2/32 2001:db8::2/128 10.123.0.0/16 192.0.2.3/32]",
		`{"chain": [{"type": "tor", "onion_support": false}]}`:                                                                    "[]",
	} {
		c := &chain{hops: parse(t, document).Network.Chain}
		if got := fmt.Sprint(c.reservedAddresses()); got != want {
			t.Errorf("%s: got %s, want %s", document, got, want)
		}
	}
}

func TestEnter(t *testing.T) {
	ip4, ip6 := []network.Version{network.IPv4}, []network.Version{network.IPv6}
	both := []network.Version{network.IPv4, network.IPv6}
	for _, test := range []struct {
		name     string
		before   chain
		tunnel   tunnel.Tunnel
		bypassed bool
		want     chain
	}{
		{"everything uses the tunnel", chain{provided: both, available: ip4, noUDP: true, mtu: 9000},
			tunnel.Tunnel{MTU: 1420, Reach: network.Reach{Versions: both, Internet: both}}, false,
			chain{provided: both, available: both, mtu: 1420}},
		{"the tunnel supports less than the previous hop", chain{provided: both, available: both},
			tunnel.Tunnel{MTU: 65520, NoUDP: true, Reach: network.Reach{Versions: ip4, Internet: ip4}}, false,
			chain{provided: ip4, available: ip4, noUDP: true, mtu: 65520}},
		{"a small MTU", chain{provided: ip4, available: ip4},
			tunnel.Tunnel{MTU: 1200, Reach: network.Reach{Versions: ip4}}, false,
			chain{provided: ip4, available: ip4, mtu: minMTU}},
		// Only some networks use the tunnel, so what the previous hop supports is still possible.
		{"IPv6 bypasses the tunnel", chain{provided: both, available: ip6, noUDP: true},
			tunnel.Tunnel{MTU: 1420, Reach: network.Reach{Versions: ip4}}, true,
			chain{provided: both, available: both, noUDP: true, mtu: 1420}},
		{"the previous hop does not support IPv6", chain{provided: ip4, available: ip4, mtu: 1400},
			tunnel.Tunnel{MTU: 65520, Reach: network.Reach{Versions: ip4}}, true,
			chain{provided: ip4, available: ip4, mtu: 1400}},
		{"larger packets than those of a usual link", chain{provided: ip4, available: ip4},
			tunnel.Tunnel{MTU: 65520, Reach: network.Reach{Versions: ip6}}, true,
			chain{provided: both, available: both, mtu: usualMTU}},
	} {
		got := test.before
		got.versions, test.want.versions = both, both
		got.enter(&test.tunnel, test.bypassed)
		if !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %v, %v, %v and %d, want %v, %v, %v and %d", test.name, got.provided, got.available, got.noUDP, got.mtu,
				test.want.provided, test.want.available, test.want.noUDP, test.want.mtu)
		}
	}
}

func TestChooseServers(t *testing.T) {
	const own = "10.0.0.2" // at the end of the link
	link := network.Link{Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/30"), netip.MustParsePrefix("fd00::/64")}}
	server := func(address string, tcp bool) hops.DNSServer {
		return hops.DNSServer{Address: netip.MustParseAddrPort(address), TCP: tcp}
	}
	for name, test := range map[string]struct {
		servers []hops.DNSServer
		noUDP   bool
		content string // of resolv.conf
		overTCP string
	}{
		"none": {},
		"UDP":  {servers: []hops.DNSServer{server("192.0.2.1:53", false), server("[2001:db8::1]:53", false)}, content: "192.0.2.1 2001:db8::1"},
		"TCP": {
			servers: []hops.DNSServer{server("192.0.2.1:53", true), server("192.0.2.2:5353", true)},
			content: own, overTCP: "192.0.2.1:53 192.0.2.2:5353",
		},
		"both": {
			servers: []hops.DNSServer{server("192.0.2.1:53", false), server("192.0.2.2:53", true)},
			content: own + " 192.0.2.1", overTCP: "192.0.2.2:53",
		},
		"hop without UDP": {servers: []hops.DNSServer{server("192.0.2.1:53", false)}, noUDP: true, content: own, overTCP: "192.0.2.1:53"},
	} {
		t.Run(name, func(t *testing.T) {
			c := &chain{
				noUDP: test.noUDP, localServer: loopbackIPv4, ownServer: []netip.Addr{loopbackIPv4}, provider: new(provider), withoutServers: 1,
			}
			c.chooseServers(test.servers, link)
			var content, overTCP []string
			for _, server := range dns.ParseResolvConf(c.resolvConf) {
				content = append(content, server.String())
			}
			for _, server := range c.tcpServers {
				overTCP = append(overTCP, server.String())
			}
			if got := strings.Join(content, " "); got != test.content || c.resolvConf == nil {
				t.Errorf("got the servers %q in resolv.conf (%#v), want %q", got, c.resolvConf, test.content)
			}
			if got := strings.Join(overTCP, " "); got != test.overTCP {
				t.Errorf("got the servers %q for TCP, want %q", got, test.overTCP)
			}
			var want []netip.Addr
			if test.overTCP != "" {
				want = []netip.Addr{netip.MustParseAddr(own), netip.MustParseAddr("fd00::2")}
			}
			if !slices.Equal(c.ownServer, want) {
				t.Errorf("got the own server %v, want %v", c.ownServer, want)
			}
			if c.localServer.IsValid() || c.provider != nil || c.withoutServers != -1 {
				t.Errorf("got the local server %v, the provider %v and hop %d without servers", c.localServer, c.provider, c.withoutServers)
			}
		})
	}
}

func TestNamespaceList(t *testing.T) {
	var list namespaceList
	if _, err := list.find(-1); err != errBeingSetUp {
		t.Errorf("got the error %v during the setup, want %v", err, errBeingSetUp)
	}
	sets := []*netns.Namespace{{}, {}, {}}
	list.set(sets)
	for index, want := range map[int]int{0: 0, 1: 1, 2: 2, -1: 2, -2: 1, -3: 0} {
		if got, err := list.find(index); err != nil || got != sets[want] {
			t.Errorf("index %d: got another set than %d (%v)", index, want, err)
		}
	}
	for _, index := range []int{3, -4} {
		if _, err := list.find(index); err == nil || !strings.Contains(err.Error(), "from 0 to 2") {
			t.Errorf("index %d: got the error %v", index, err)
		}
	}
}

func TestFindResolvConf(t *testing.T) {
	const reachable, local = "search example.org\nnameserver 192.0.2.1\n", "nameserver 127.0.0.53\noptions edns0\n"
	for name, test := range map[string]struct {
		first, second, want string
		local               string // the server if it only answers the host itself
	}{
		"reachable":            {reachable, "nameserver 1.1.1.1\n", reachable, ""},
		"local":                {local, reachable, reachable, ""},
		"both local":           {local, "nameserver ::1\n", local, "127.0.0.53"},
		"only one is local":    {local + reachable, "nameserver 1.1.1.1\n", local + reachable, ""},
		"local, no other file": {local, "", local, "127.0.0.53"},
		"several local ones":   {"nameserver ::1\n" + local, "", "nameserver ::1\n" + local, "::1"},
		"zone":                 {"nameserver fe80::1%eth0\n", "", "nameserver fe80::1%eth0\n", "fe80::1%eth0"},
		"unspecified":          {"nameserver 0.0.0.0\n", "", "nameserver 0.0.0.0\n", "127.0.0.1"},
		"unspecified, IPv6":    {"nameserver ::\n", "", "nameserver ::\n", "::1"},
		"no server":            {"# empty\n", "", "# empty\n", "127.0.0.1"},
		"no server, two files": {"# empty\n", reachable, reachable, ""},
	} {
		directory := t.TempDir()
		first, second := filepath.Join(directory, "first"), filepath.Join(directory, "second")
		if err := os.WriteFile(first, []byte(test.first), 0o600); err != nil {
			t.Fatal(err)
		}
		if test.second != "" {
			if err := os.WriteFile(second, []byte(test.second), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var wantLocal netip.Addr
		if test.local != "" {
			wantLocal = netip.MustParseAddr(test.local)
		}
		if got, local, err := findResolvConf(first, second); err != nil || string(got) != test.want || local != wantLocal {
			t.Errorf("%s: got %q, %v (%v), want %q, %v", name, got, local, err, test.want, wantLocal)
		}
	}
	if got, local, err := findResolvConf(filepath.Join(t.TempDir(), "missing"), "/etc/passwd"); err != nil || got != nil || local != loopbackIPv4 {
		t.Errorf("got %q, %v (%v) without a file", got, local, err)
	}
	if _, _, err := findResolvConf(t.TempDir(), "/etc/passwd"); err == nil {
		t.Error("no error for a directory")
	}
}

func TestIdentify(t *testing.T) {
	remote := &ipc.Error{Message: ErrStopped.Error()}
	for _, err := range []error{remote, errors.Join(remote, errors.New("something is left"))} {
		got := identify(err)
		if !errors.Is(got, ErrStopped) || errors.Is(got, ErrAlreadyRunning) || got.Error() != err.Error() {
			t.Errorf("got %#v for %q", got, err)
		}
	}
	other := &ipc.Error{Message: "another reason"}
	if got := identify(other); got != error(other) {
		t.Errorf("got %#v for another error", got)
	}
	if got := identify(nil); got != nil {
		t.Errorf("got %#v without an error", got)
	}
}
