package session

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/reexec"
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
		"chain": {document: `{"chain": [{"type": "dummy", "dns": ["1.1.1.1", "tcp://1.1.1.1"]}, {"type": "tor"}]}`, root: true, want: []string{
			"network.chain[0].dns[1]: is not supported yet", `network.chain[1]: the hop type "tor" is not supported yet`,
		}},
		"port forwarding": {document: `{"network": {"port_forwarding": {"local": ["tcp://127.0.0.1:1:127.0.0.1:2"]}}}`},
		"sandbox": {
			document: `{"sandbox": {"virtuser": "a", "paths": {}, "gui": true, "audio": true, "gvisor": true, "unpriv_user_ns": false}}`,
			want: []string{
				"sandbox.virtuser: is not supported yet", "sandbox.paths: is not supported yet", "sandbox.gui: is not supported yet",
				"sandbox.audio: is not supported yet", "sandbox.gvisor: is not supported yet", "sandbox.unpriv_user_ns: is not supported yet",
			},
		},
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
	prefix := netip.MustParsePrefix
	both := []network.Version{network.IPv4, network.IPv6}
	c := &chain{hops: []hops.Hop{&hops.Dummy{}, &hops.Dummy{}}, versions: both, available: both}
	defaults := []netip.Prefix{prefix("0.0.0.0/0"), prefix("::/0")}
	expect := func(hop int, want ...netip.Prefix) {
		t.Helper()
		if got := c.routes(hop); len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Errorf("got the routes %v for hop %d, want %v", got, hop, want)
		}
	}
	expect(0, defaults...)
	expect(1, defaults...)
	c.Config.Network.Routes = []netip.Prefix{prefix("10.0.0.0/8"), prefix("2001:db8::/32")}
	expect(0, defaults...) // Only the programs of the user are restricted.
	expect(1, c.Config.Network.Routes...)
	c.available = both[:1] // The host has no access to the internet with IPv6, but maybe to other networks.
	expect(0, prefix("0.0.0.0/0"))
	expect(1, c.Config.Network.Routes...)
	c.versions = both[:1]
	expect(0, prefix("0.0.0.0/0"))
	expect(1, prefix("10.0.0.0/8"))
	c.Config.Network.Routes = []netip.Prefix{}
	expect(1)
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
