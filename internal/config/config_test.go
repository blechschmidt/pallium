package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/hops"
)

// testShell is the value of SHELL during the tests.
const testShell = "/bin/test-shell"

// emptyConfig returns the configuration of the profile {}.
func emptyConfig() Config {
	return Config{
		Network: Network{SlirpBackend: SlirpEmbedded}, Sandbox: Sandbox{Hostname: "pallium"},
		Run: Run{Command: []string{testShell}},
	}
}

// parseTest describes the result of reading a profile. The result is either a configuration or an error message without
// its introduction "invalid profile:". If there are several mistakes, the message starts with a line break.
type parseTest struct {
	document string
	// change turns the configuration of the empty profile into the expected one.
	change  func(*Config)
	wantErr string
}

func (test parseTest) run(t *testing.T) {
	t.Helper()
	t.Setenv("SHELL", testShell)
	profile, err := Parse([]byte(test.document))
	// The format makes no difference for the meaning of a profile and for the mistakes in it. Every JSON document is also in YAML format.
	config, yamlErr := decode([]byte(test.document), ".yml")
	if yamlErr != nil {
		yamlErr = &InvalidError{Err: yamlErr}
	}
	if !strings.HasPrefix(test.wantErr, "invalid JSON ") && (fmt.Sprint(yamlErr) != fmt.Sprint(err) || err == nil && !reflect.DeepEqual(config, profile.Config)) {
		t.Errorf("in YAML format, got  %s\nwith the error %v", dump(t, config), yamlErr)
	}
	if test.wantErr != "" {
		want := "invalid profile: " + test.wantErr
		if strings.HasPrefix(test.wantErr, "\n") {
			want = "invalid profile:" + test.wantErr
		}
		if err == nil || err.Error() != want {
			t.Errorf("got the error %q, want %q", err, want)
		}
		return
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := emptyConfig()
	if test.change != nil {
		test.change(&want)
	}
	if !reflect.DeepEqual(profile.Config, want) {
		t.Errorf("got  %s\nwant %s", dump(t, profile.Config), dump(t, want))
	}
	// The configuration of a valid profile is valid and complete.
	if again, err := New(profile.Config); err != nil || !reflect.DeepEqual(again.Config, profile.Config) {
		t.Errorf("creating a profile from the configuration failed or changed it: %v", err)
	}
}

func runParseTests(t *testing.T, tests map[string]parseTest) {
	t.Helper()
	for name, test := range tests {
		t.Run(name, func(t *testing.T) { test.run(t) })
	}
}

// dump returns a readable representation of a configuration.
func dump(t *testing.T, config Config) string {
	t.Helper()
	text, err := json.Marshal(config, json.WithMarshalers(json.JoinMarshalers(
		json.MarshalFunc(func(d time.Duration) ([]byte, error) { return json.Marshal(d.String()) }),
		json.MarshalFunc(func(h hops.Hop) ([]byte, error) { return json.Marshal(fmt.Sprintf("%+v", reflect.ValueOf(h).Elem())) }),
	)))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func prefixes(networks ...string) []netip.Prefix {
	result := make([]netip.Prefix, len(networks))
	for i, network := range networks {
		result[i] = netip.MustParsePrefix(network)
	}
	return result
}

// defaultTor returns the hop {"type": "tor"}.
func defaultTor() *hops.Tor {
	return &hops.Tor{Timeout: 5 * time.Minute, CircuitBuildTimeout: time.Minute}
}

func TestParseNetwork(t *testing.T) {
	tor := func(c *Config) { c.Network.Chain = []hops.Hop{defaultTor()} }
	for group, tests := range map[string]map[string]parseTest{
		"top_level_chain": {
			"one hop":  {document: `{"chain": [{"type": "tor"}]}`, change: tor},
			"empty":    {document: `{"chain": []}`, change: func(c *Config) { c.Network.Chain = []hops.Hop{} }},
			"no array": {document: `{"chain": {"type": "tor"}}`, wantErr: "chain: must be an array, not an object"},
			"location": {
				document: `{"chain": [{"type": "tor"}, {"type": "tor", "timeout": "1"}]}`,
				wantErr:  "chain[1].timeout: must be a number of seconds, not a string",
			},
			"with other objects": {
				document: `{"run": {"quiet": true}, "chain": [{"type": "tor"}], "sandbox": {"gvisor": true}}`,
				change: func(c *Config) {
					tor(c)
					c.Run.Quiet = true
					c.Sandbox.GVisor = true
				},
			},
		},
		"chain_and_network": {
			"both": {
				document: `{"network": {"kill_switch": true}, "chain": []}`,
				wantErr:  `chain: cannot be combined with the property "network"; use network.chain instead`,
			},
			"other order": {
				document: `{"chain": [], "network": {}}`,
				wantErr:  `chain: cannot be combined with the property "network"; use network.chain instead`,
			},
		},
		"top_level_bridge": {
			"alone":      {document: `{"bridge": {"name": "br"}}`, wantErr: `bridge: this property must be inside the object "network", as network.bridge`},
			"with chain": {document: `{"chain": [], "bridge": {}}`, wantErr: `bridge: this property must be inside the object "network", as network.bridge`},
			"null":       {document: `{"bridge": null}`, wantErr: `bridge: this property must be inside the object "network", as network.bridge`},
		},
		"empty": {
			"object":  {document: `{"network": {}}`},
			"missing": {document: `{}`},
			"null":    {document: `{"network": null}`, wantErr: "network: must be an object, not null"},
		},
		"chain": {
			"one hop": {document: `{"network": {"chain": [{"type": "tor"}]}}`, change: tor},
			"order": {
				document: `{"network": {"chain": [
					{"type": "wireguard", "config": "a"}, {"type": "tor"}, {"type": "wireguard", "config": "b"}
				]}}`,
				change: func(c *Config) {
					c.Network.Chain = []hops.Hop{&hops.WireGuard{Config: "a"}, defaultTor(), &hops.WireGuard{Config: "b"}}
				},
			},
			"unknown property": {
				document: `{"network": {"chain": [{"type": "wireguard", "config": "a", "user": "b"}]}}`,
				wantErr:  "network.chain[0].user: unknown property (supported: config, dns, quiet, type)",
			},
			"mistakes in several hops": {
				document: `{"network": {"chain": [{"type": "openvpn"}, {"type": "tor"}, {"type": "vpn"}, null]}}`,
				wantErr: "\n  network.chain[0]: the property \"config\" is required\n" +
					"  network.chain[2].type: unknown hop type \"vpn\" " +
					"(supported: dummy, http, openvpn, ppp, script, socks, ssh, tor, wireguard)\n" +
					"  network.chain[3]: must be an object, not null",
			},
		},
		"socks": {
			"test_config.py": {
				document: `{"network": {"chain": [
					{"type": "socks", "address": "127.0.0.1:1080", "username": "johndoe", "password": "secret"}
				]}}`,
				change: func(c *Config) {
					c.Network.Chain = []hops.Hop{&hops.SOCKS{
						Address:  netip.MustParseAddrPort("127.0.0.1:1080"),
						Username: "johndoe", Password: "secret",
						Version: 5,
					}}
				},
			},
		},
		"bridge": {
			"null":  {document: `{"network": {"bridge": null}}`},
			"empty": {document: `{"network": {"bridge": {}}}`, change: func(c *Config) { c.Network.Bridge = &Bridge{} }},
			"all properties": {
				document: `{"network": {"bridge": {
					"name": "torbr", "dhcp": true, "routes": ["10.0.0.0/8", "2001:db8::1"], "reserved_bypass": false,
					"eth_bridge": {"name": "br0", "devices": ["eth0", "eth1"]}
				}}}`,
				change: func(c *Config) {
					c.Network.Bridge = &Bridge{
						Name: "torbr", DHCP: true, Routes: prefixes("10.0.0.0/8", "2001:db8::1/128"),
						EthernetBridge:        &EthernetBridge{Name: "br0", Devices: []string{"eth0", "eth1"}},
						DisableReservedBypass: true,
					}
				},
			},
			"explicit defaults": {
				document: `{"network": {"bridge": {
					"name": null, "dhcp": false, "routes": null, "eth_bridge": null, "reserved_bypass": true
				}}}`,
				change: func(c *Config) { c.Network.Bridge = &Bridge{} },
			},
			"generated name of Ethernet bridge": {
				document: `{"network": {"bridge": {"eth_bridge": {"name": null, "devices": ["eth0"]}}}}`,
				change: func(c *Config) {
					c.Network.Bridge = &Bridge{EthernetBridge: &EthernetBridge{Devices: []string{"eth0"}}}
				},
			},
			"unknown property": {
				document: `{"network": {"bridge": {"nane": "br0"}}}`,
				wantErr:  "network.bridge.nane: unknown property (supported: dhcp, eth_bridge, name, reserved_bypass, routes)",
			},
			"mistakes": {
				document: `{"network": {"bridge": {"name": "a name that is too long", "eth_bridge": {}}}}`,
				wantErr:  "network.bridge.eth_bridge.devices: must contain at least one network interface",
			},
			"wrong names": {
				document: `{"network": {"bridge": {"name": "a b"}}}`,
				wantErr:  `network.bridge.name: "a b" is not a valid interface name`,
			},
			"empty names": {
				document: `{"network": {"bridge": {"name": "", "eth_bridge": {"name": "", "devices": ["eth0"]}}}}`,
				wantErr:  "\n  network.bridge.name: must not be empty\n  network.bridge.eth_bridge.name: must not be empty",
			},
			"wrong devices": {
				document: `{"network": {"bridge": {"eth_bridge": {"name": "a/b", "devices": ["eth0", "", "a:b"]}}}}`,
				wantErr: "\n  network.bridge.eth_bridge.name: \"a/b\" is not a valid interface name\n" +
					"  network.bridge.eth_bridge.devices[1]: the interface name \"\" must have between 1 and 15 bytes\n" +
					"  network.bridge.eth_bridge.devices[2]: \"a:b\" is not a valid interface name",
			},
			"wrong route": {
				document: `{"network": {"bridge": {"routes": ["10.0.0.1/8"]}}}`,
				wantErr: "network.bridge.routes[0]: 10.0.0.1/8 is not the address of a network; the network that contains it " +
					"is 10.0.0.0/8",
			},
		},
		"routes": {
			"null":  {document: `{"network": {"routes": null}}`},
			"empty": {document: `{"network": {"routes": []}}`, change: func(c *Config) { c.Network.Routes = prefixes() }},
			"networks": {
				document: `{"network": {"routes": ["10.0.0.0/8", "192.0.2.1", "::/0"]}}`,
				change:   func(c *Config) { c.Network.Routes = prefixes("10.0.0.0/8", "192.0.2.1/32", "::/0") },
			},
			"wrong": {
				document: `{"network": {"routes": ["10.0.0.0/33", "example.com"]}}`,
				wantErr: "\n  network.routes[0]: \"10.0.0.0/33\" is not an IP network in CIDR notation, such as 10.0.0.0/8\n" +
					"  network.routes[1]: \"example.com\" is not an IP address",
			},
		},
		"kill_switch": {
			"true":  {document: `{"network": {"kill_switch": true}}`},
			"false": {document: `{"network": {"kill_switch": false}}`, change: func(c *Config) { c.Network.DisableKillSwitch = true }},
		},
		"outbound_interface": {
			"null":  {document: `{"network": {"outbound_interface": null}}`},
			"name":  {document: `{"network": {"outbound_interface": "eth0"}}`, change: func(c *Config) { c.Network.OutboundInterface = "eth0" }},
			"empty": {document: `{"network": {"outbound_interface": ""}}`, wantErr: "network.outbound_interface: must not be empty"},
			"wrong": {document: `{"network": {"outbound_interface": "/dev/eth0"}}`, wantErr: `network.outbound_interface: "/dev/eth0" is not a valid interface name`},
		},
		"force_slirp": {
			"true":  {document: `{"network": {"force_slirp": true}}`, change: func(c *Config) { c.Network.ForceSlirp = true }},
			"false": {document: `{"network": {"force_slirp": false}}`},
		},
		"slirp_backend": {
			"embedded": {document: `{"network": {"slirp_backend": "embedded"}}`},
			"external": {
				document: `{"network": {"slirp_backend": "external"}}`,
				change:   func(c *Config) { c.Network.SlirpBackend = SlirpExternal },
			},
			"slirpnetstack": {
				document: `{"network": {"slirp_backend": "slirpnetstack"}}`,
				change:   func(c *Config) { c.Network.SlirpBackend = SlirpNetstack },
			},
			"slirp4netns": {
				document: `{"network": {"slirp_backend": "slirp4netns"}}`,
				change:   func(c *Config) { c.Network.SlirpBackend = Slirp4netns },
			},
			"wrong": {
				document: `{"network": {"slirp_backend": "passt"}}`,
				wantErr:  `network.slirp_backend: must be "embedded", "external", "slirpnetstack" or "slirp4netns"`,
			},
			"empty": {
				document: `{"network": {"slirp_backend": ""}}`,
				wantErr:  `network.slirp_backend: must be "embedded", "external", "slirpnetstack" or "slirp4netns"`,
			},
		},
	} {
		t.Run(group, func(t *testing.T) { runParseTests(t, tests) })
	}
}

func TestParsePortForwarding(t *testing.T) {
	document := func(forward string) string {
		return `{"network": {"port_forwarding": {"local": [` + forward + `]}}}`
	}
	want := func(forwards ...LocalForward) func(*Config) {
		return func(c *Config) { c.Network.PortForwarding.Local = append([]LocalForward{}, forwards...) }
	}
	forward := func(protocol, host, guest string) LocalForward {
		return LocalForward{
			Protocol: protocol, Host: netip.MustParseAddrPort(host), Guest: netip.MustParseAddrPort(guest),
		}
	}
	const location = "network.port_forwarding.local[0]: "
	const wrongFormat = location + "must have the format <udp|tcp>://<host_ip>:<host_port>:<guest_ip>:<guest_port>"
	for group, tests := range map[string]map[string]parseTest{
		"valid": {
			"missing": {document: `{"network": {"port_forwarding": {}}}`},
			"empty":   {document: document(``), change: want()},
			"tcp": {
				document: document(`"tcp://127.0.0.1:8080:10.0.2.100:80"`),
				change:   want(forward("tcp", "127.0.0.1:8080", "10.0.2.100:80")),
			},
			"several": {
				document: document(`"udp://0.0.0.0:5353:127.0.0.1:53", "TCP://127.0.0.1:65535:192.168.1.2:1"`),
				change: want(
					forward("udp", "0.0.0.0:5353", "127.0.0.1:53"), forward("tcp", "127.0.0.1:65535", "192.168.1.2:1")),
			},
		},
		"invalid": {
			"protocol":       {document: document(`"sctp://127.0.0.1:1:127.0.0.1:2"`), wantErr: location + `the protocol must be tcp or udp, not "sctp"`},
			"no protocol":    {document: document(`"127.0.0.1:1:127.0.0.1:2"`), wantErr: wrongFormat},
			"empty protocol": {document: document(`"://127.0.0.1:1:127.0.0.1:2"`), wantErr: location + `the protocol must be tcp or udp, not ""`},
			"empty":          {document: document(`""`), wantErr: wrongFormat},
			"no guest":       {document: document(`"tcp://127.0.0.1:1"`), wantErr: wrongFormat},
			"too long":       {document: document(`"tcp://127.0.0.1:1:127.0.0.1:2:3"`), wantErr: wrongFormat},
			"IPv6":           {document: document(`"tcp://[::1]:1:[::1]:2"`), wantErr: wrongFormat},
			"host name":      {document: document(`"tcp://localhost:1:127.0.0.1:2"`), wantErr: location + `"localhost" is not an IP address`},
			"guest name":     {document: document(`"tcp://127.0.0.1:1:web:2"`), wantErr: location + `"web" is not an IP address`},
			"host port":      {document: document(`"tcp://127.0.0.1:99999:127.0.0.1:2"`), wantErr: location + `"99999" is not a port number between 1 and 65535`},
			"guest port":     {document: document(`"tcp://127.0.0.1:1:127.0.0.1:0"`), wantErr: location + `"0" is not a port number between 1 and 65535`},
			"no host":        {document: document(`"tcp://:1:127.0.0.1:2"`), wantErr: location + `"" is not an IP address`},
			"number":         {document: document(`8080`), wantErr: location + "must be a string, not a number"},
			"no list":        {document: `{"network": {"port_forwarding": {"local": "a"}}}`, wantErr: "network.port_forwarding.local: must be an array, not a string"},
			"no object":      {document: `{"network": {"port_forwarding": []}}`, wantErr: "network.port_forwarding: must be an object, not an array"},
		},
	} {
		t.Run(group, func(t *testing.T) { runParseTests(t, tests) })
	}
}

func TestLocalForwardString(t *testing.T) {
	const text = "udp://127.0.0.1:5353:10.0.2.100:53"
	forward, err := parseLocalForward(text)
	if err != nil {
		t.Fatal(err)
	}
	if got := forward.String(); got != text {
		t.Errorf("got %q, want %q", got, text)
	}
}

func TestParseRun(t *testing.T) {
	command := func(command ...string) func(*Config) {
		return func(c *Config) { c.Run.Command = command }
	}
	for group, tests := range map[string]map[string]parseTest{
		"string": {
			"program": {document: `{"run": {"command": "chromium"}}`, change: command("/bin/sh", "-c", "chromium")},
			"line": {
				document: `{"run": {"command": "echo \"$HOME\" | wc -c > /dev/null; exit 3"}}`,
				change:   command("/bin/sh", "-c", `echo "$HOME" | wc -c > /dev/null; exit 3`),
			},
			"empty": {document: `{"run": {"command": ""}}`, change: command("/bin/sh", "-c", "")},
		},
		"array": {
			"program":     {document: `{"run": {"command": ["chromium"]}}`, change: command("chromium")},
			"arguments":   {document: `{"run": {"command": ["echo", "$HOME", "", "a b"]}}`, change: command("echo", "$HOME", "", "a b")},
			"empty":       {document: `{"run": {"command": []}}`, wantErr: "run.command: must contain a program"},
			"no program":  {document: `{"run": {"command": ["", "a"]}}`, wantErr: "run.command: must contain a program"},
			"wrong types": {document: `{"run": {"command": ["sleep", 5]}}`, wantErr: "run.command[1]: must be a string, not a number"},
		},
		"default": {
			"no run":     {document: `{}`, change: command(testShell)},
			"no command": {document: `{"run": {}}`, change: command(testShell)},
			"quiet":      {document: `{"run": {"quiet": true}}`, change: func(c *Config) { c.Run.Quiet = true }},
			"not quiet":  {document: `{"run": {"quiet": false}}`},
		},
		"null": {
			"command": {document: `{"run": {"command": null}}`, change: command(testShell)},
			"quiet":   {document: `{"run": {"quiet": null}}`, wantErr: "run.quiet: must be true or false, not null"},
		},
	} {
		t.Run(group, func(t *testing.T) { runParseTests(t, tests) })
	}

	for name, set := range map[string]func(t *testing.T){
		"SHELL is not set": func(t *testing.T) {
			t.Setenv("SHELL", "") // restores the variable after the test
			os.Unsetenv("SHELL")
		},
		"SHELL is empty": func(t *testing.T) { t.Setenv("SHELL", "") },
	} {
		t.Run("default/"+name, func(t *testing.T) {
			set(t)
			profile, err := Parse([]byte(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := profile.Config.Run.Command, []string{"/usr/bin/sh"}; !reflect.DeepEqual(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestParseSandbox(t *testing.T) {
	user := func(u VirtualUser) func(*Config) {
		return func(c *Config) { c.Sandbox.VirtualUser = &u }
	}
	paths := func(p Paths) func(*Config) {
		return func(c *Config) { c.Sandbox.Paths = &p }
	}
	const invalidName = " is not a valid user name: it can have up to 32 lower-case letters, digits, underscores and " +
		"hyphens, and must start with a letter or an underscore"
	longName := strings.Repeat("a", 32)
	for group, tests := range map[string]map[string]parseTest{
		"virtuser_string": {
			"name":         {document: `{"sandbox": {"virtuser": "zoom"}}`, change: user(VirtualUser{Name: "zoom", Skeleton: "/etc/skel"})},
			"temporary":    {document: `{"sandbox": {"virtuser": "$tmp"}}`, change: user(VirtualUser{Name: "$tmp", Skeleton: "/etc/skel"})},
			"32 letters":   {document: `{"sandbox": {"virtuser": "` + longName + `"}}`, change: user(VirtualUser{Name: longName, Skeleton: "/etc/skel"})},
			"33 letters":   {document: `{"sandbox": {"virtuser": "` + longName + `a"}}`, wantErr: `sandbox.virtuser: "` + longName + `a"` + invalidName},
			"upper case":   {document: `{"sandbox": {"virtuser": "John"}}`, wantErr: `sandbox.virtuser: "John"` + invalidName},
			"path":         {document: `{"sandbox": {"virtuser": "../john"}}`, wantErr: `sandbox.virtuser: "../john"` + invalidName},
			"line break":   {document: `{"sandbox": {"virtuser": "john\n"}}`, wantErr: `sandbox.virtuser: "john\n"` + invalidName},
			"empty":        {document: `{"sandbox": {"virtuser": ""}}`, wantErr: `sandbox.virtuser: ""` + invalidName},
			"other dollar": {document: `{"sandbox": {"virtuser": "$john"}}`, wantErr: `sandbox.virtuser: "$john"` + invalidName},
		},
		"virtuser_object": {
			"name":           {document: `{"sandbox": {"virtuser": {"name": "zoom"}}}`, change: user(VirtualUser{Name: "zoom", Skeleton: "/etc/skel"})},
			"temporary":      {document: `{"sandbox": {"virtuser": {"name": "$tmp"}}}`, change: user(VirtualUser{Name: "$tmp", Skeleton: "/etc/skel"})},
			"skeleton":       {document: `{"sandbox": {"virtuser": {"name": "a", "skeleton": "/b"}}}`, change: user(VirtualUser{Name: "a", Skeleton: "/b"})},
			"false":          {document: `{"sandbox": {"virtuser": {"name": "a", "skeleton": false}}}`, change: user(VirtualUser{Name: "a", NoSkeleton: true})},
			"null":           {document: `{"sandbox": {"virtuser": {"name": "a", "skeleton": null}}}`, change: user(VirtualUser{Name: "a", NoSkeleton: true})},
			"empty skeleton": {document: `{"sandbox": {"virtuser": {"name": "a", "skeleton": ""}}}`, change: user(VirtualUser{Name: "a", NoSkeleton: true})},
			"wrong name":     {document: `{"sandbox": {"virtuser": {"name": "0"}}}`, wantErr: `sandbox.virtuser.name: "0"` + invalidName},
			"empty name":     {document: `{"sandbox": {"virtuser": {"name": ""}}}`, wantErr: "sandbox.virtuser.name: must not be empty"},
			"no name":        {document: `{"sandbox": {"virtuser": {"skeleton": "/b"}}}`, wantErr: `sandbox.virtuser: the property "name" is required`},
			"true":           {document: `{"sandbox": {"virtuser": {"name": "a", "skeleton": true}}}`, wantErr: "sandbox.virtuser.skeleton: must be a string or false, not true"},
			"unknown property": {
				document: `{"sandbox": {"virtuser": {"name": "a", "home": "/b"}}}`,
				wantErr:  "sandbox.virtuser.home: unknown property (supported: name, skeleton)",
			},
		},
		"gui_and_temporary_user": {
			"test_config.py": {
				document: `{"sandbox": {"gui": true, "virtuser": "$tmp"}}`,
				change: func(c *Config) {
					c.Sandbox.GUI = GUIXpra
					c.Sandbox.VirtualUser = &VirtualUser{Name: TemporaryUser, Skeleton: "/etc/skel"}
				},
			},
		},
		"gui": {
			"true":   {document: `{"sandbox": {"gui": true}}`, change: func(c *Config) { c.Sandbox.GUI = GUIXpra }},
			"xpra":   {document: `{"sandbox": {"gui": "xpra"}}`, change: func(c *Config) { c.Sandbox.GUI = GUIXpra }},
			"expose": {document: `{"sandbox": {"gui": "expose"}}`, change: func(c *Config) { c.Sandbox.GUI = GUIExpose }},
			"false":  {document: `{"sandbox": {"gui": false}}`},
		},
		"paths": {
			"empty": {document: `{"sandbox": {"paths": {}}}`, change: paths(Paths{Mode: PathModeAppend})},
			"all properties": {
				document: `{"sandbox": {"paths": {
					"mode": "base", "blacklist": ["/", "/mnt/*"], "whitelist": ["/usr", "/dev/video*", "/etc/"],
					"bind": [["/mnt", "/home/you/Downloads"], ["/a", "relative/b"]], "fsmount": [["/tmp", "tmpfs"]]
				}}}`,
				change: paths(Paths{
					Mode: PathModeBase, Blacklist: []string{"/", "/mnt/*"},
					Whitelist: []string{"/usr", "/dev/video*", "/etc/"},
					Bind:      []BindMount{{"/mnt", "/home/you/Downloads"}, {"/a", "relative/b"}},
					FSMount:   []FSMount{{"/tmp", "tmpfs"}},
				}),
			},
			"mode": {document: `{"sandbox": {"paths": {"mode": "append"}}}`, change: paths(Paths{Mode: PathModeAppend})},
		},
		"files": {
			"documentation": { // This is how doc/examples.md used to describe a shared folder.
				document: `{"sandbox": {"files": {"bind": [["/mnt", "/home/you/Downloads"]]}, "virtuser": "johndoe"}}`,
				change: func(c *Config) {
					c.Sandbox.Paths = &Paths{Mode: PathModeAppend, Bind: []BindMount{{"/mnt", "/home/you/Downloads"}}}
					c.Sandbox.VirtualUser = &VirtualUser{Name: "johndoe", Skeleton: "/etc/skel"}
				},
			},
			"location": {
				document: `{"sandbox": {"files": {"whitelist": ["usr"]}}}`,
				wantErr:  `sandbox.files.whitelist[0]: "usr" is not an absolute path`,
			},
			"files and paths": {
				document: `{"sandbox": {"files": {}, "paths": {}}}`,
				wantErr:  `sandbox.files: cannot be combined with the property "paths", which has the same meaning`,
			},
		},
		"other": {
			"booleans": {
				document: `{"sandbox": {"audio": true, "gvisor": true, "unpriv_user_ns": false}}`,
				change: func(c *Config) {
					c.Sandbox.Audio, c.Sandbox.GVisor, c.Sandbox.DisableUserNamespaces = true, true, true
				},
			},
			"default booleans": {document: `{"sandbox": {"audio": false, "gvisor": false}}`},
			"all namespaces": {
				document: `{"sandbox": {"unpriv_user_ns": true}}`, change: func(c *Config) { c.Sandbox.AllowMountNamespaces = true },
			},
			"workdir":         {document: `{"sandbox": {"workdir": "/tmp"}}`, change: func(c *Config) { c.Sandbox.Workdir = "/tmp" }},
			"default workdir": {document: `{"sandbox": {"workdir": null}}`},
			"current workdir": {document: `{"sandbox": {"workdir": ""}}`, change: func(c *Config) { c.Sandbox.Workdir = "." }},
			"hostname":        {document: `{"sandbox": {"hostname": "my-pc"}}`, change: func(c *Config) { c.Sandbox.Hostname = "my-pc" }},
			"user":            {document: `{"sandbox": {"user": "nobody"}}`, change: func(c *Config) { c.Sandbox.User = "nobody" }},
			"64 letters":      {document: `{"sandbox": {"hostname": "` + longName + longName + `"}}`, change: func(c *Config) { c.Sandbox.Hostname = longName + longName }},
			"empty":           {document: `{"sandbox": {}}`},
		},
		"invalid": {
			"gui": {document: `{"sandbox": {"gui": "x11"}}`, wantErr: `sandbox.gui: must be true, false, "xpra" or "expose"`},
			"gui type": {
				document: `{"sandbox": {"gui": 1}}`, wantErr: `sandbox.gui: must be true, false, "xpra" or "expose", not a number`,
			},
			"empty gui":     {document: `{"sandbox": {"gui": ""}}`, wantErr: `sandbox.gui: must be true, false, "xpra" or "expose"`},
			"mode":          {document: `{"sandbox": {"paths": {"mode": "replace"}}}`, wantErr: `sandbox.paths.mode: must be "append" or "base"`},
			"empty mode":    {document: `{"sandbox": {"paths": {"mode": ""}}}`, wantErr: `sandbox.paths.mode: must be "append" or "base"`},
			"kind of rule":  {document: `{"sandbox": {"paths": {"whitelists": []}}}`, wantErr: "sandbox.paths.whitelists: unknown property (supported: bind, blacklist, fsmount, mode, whitelist)"},
			"no list":       {document: `{"sandbox": {"paths": {"whitelist": "/usr"}}}`, wantErr: "sandbox.paths.whitelist: must be an array, not a string"},
			"no paths":      {document: `{"sandbox": {"paths": null}}`, wantErr: "sandbox.paths: must be an object, not null"},
			"rule type":     {document: `{"sandbox": {"paths": {"blacklist": [["/usr"]]}}}`, wantErr: "sandbox.paths.blacklist[0]: must be a string, not an array"},
			"relative path": {document: `{"sandbox": {"paths": {"blacklist": ["~/.ssh"]}}}`, wantErr: `sandbox.paths.blacklist[0]: "~/.ssh" is not an absolute path`},
			"dots": {
				document: `{"sandbox": {"paths": {"blacklist": ["/a/../b"], "whitelist": ["/./c", "/usr..", "/.d"]}}}`,
				wantErr: "\n  sandbox.paths.blacklist[0]: \"/a/../b\" must not contain the component \"..\"\n" +
					"  sandbox.paths.whitelist[0]: \"/./c\" must not contain the component \".\"",
			},
			"root directory": {
				document: `{"sandbox": {"paths": {"whitelist": ["/"], "bind": [["/", "/a"]], "fsmount": [["//", "tmpfs"]]}}}`,
				wantErr: "\n  sandbox.paths.whitelist[0]: must not be the root directory\n" +
					"  sandbox.paths.bind[0][0]: must not be the root directory\n" +
					"  sandbox.paths.fsmount[0][0]: must not be the root directory",
			},
			"bind mount": {
				document: `{"sandbox": {"paths": {"bind": ["/a:/b", ["/a"], ["/a", "/b", "/c"], ["/a", null]]}}}`,
				wantErr: "\n  sandbox.paths.bind[0]: must be an array in the format [<path in the sandbox>, <path on the host>], " +
					"not a string\n" +
					"  sandbox.paths.bind[1]: must have the format [<path in the sandbox>, <path on the host>]\n" +
					"  sandbox.paths.bind[2]: must have the format [<path in the sandbox>, <path on the host>]\n" +
					"  sandbox.paths.bind[3][1]: must be a string, not null",
			},
			"file system mount": {
				document: `{"sandbox": {"paths": {"fsmount": [["/a"], ["a", "tmpfs"]]}}}`,
				wantErr:  "sandbox.paths.fsmount[0]: must have the format [<path in the sandbox>, <type of the file system>]",
			},
			"empty source and type": {
				document: `{"sandbox": {"paths": {"bind": [["/a", ""]], "fsmount": [["/a", ""]]}}}`,
				wantErr:  "\n  sandbox.paths.bind[0][1]: must not be empty\n  sandbox.paths.fsmount[0][1]: must not be empty",
			},
			"virtual user": {document: `{"sandbox": {"virtuser": null}}`, wantErr: "sandbox.virtuser: must be a string or an object, not null"},
			"long hostname": {
				document: `{"sandbox": {"hostname": "` + longName + longName + `a"}}`,
				wantErr: `sandbox.hostname: "` + longName + longName + `a" is not a valid host name: it can have up to 64 ` +
					"bytes and must not contain spaces",
			},
			"hostname": {
				document: `{"sandbox": {"hostname": "a\nb"}}`,
				wantErr: `sandbox.hostname: "a\nb" is not a valid host name: it can have up to 64 bytes and must not contain ` +
					"spaces",
			},
			"empty hostname": {document: `{"sandbox": {"hostname": ""}}`, wantErr: "sandbox.hostname: must not be empty"},
			"empty user":     {document: `{"sandbox": {"user": ""}}`, wantErr: "sandbox.user: must not be empty"},
			"no object":      {document: `{"sandbox": []}`, wantErr: "sandbox: must be an object, not an array"},
		},
	} {
		t.Run(group, func(t *testing.T) { runParseTests(t, tests) })
	}
}

func TestVirtualUser(t *testing.T) {
	for _, test := range []struct {
		name      string
		temporary bool
		loginName string
	}{
		{"john", false, "john"},
		{"tmp", false, "tmp"},
		{"$tmp", true, "tmp"},
	} {
		user := VirtualUser{Name: test.name}
		if user.Temporary() != test.temporary || user.LoginName() != test.loginName {
			t.Errorf("%s: got (%v, %q), want (%v, %q)",
				test.name, user.Temporary(), user.LoginName(), test.temporary, test.loginName)
		}
	}
}

func TestParseProfile(t *testing.T) {
	t.Run("unknown_property", func(t *testing.T) {
		runParseTests(t, map[string]parseTest{
			"top level": {
				document: `{"networking": {"chain": []}, "$schema": "x"}`,
				wantErr: "\n  networking: unknown property (supported: chain, network, run, sandbox)\n" +
					`  ["$schema"]: unknown property (supported: chain, network, run, sandbox)`,
			},
			"nested": {
				document: `{"network": {"kil_switch": false}, "run": {"cmd": "ls"}}`,
				wantErr: "\n  network.kil_switch: unknown property (supported: bridge, chain, force_slirp, kill_switch, " +
					"outbound_interface, port_forwarding, routes, slirp_backend)\n" +
					"  run.cmd: unknown property (supported: command, quiet)",
			},
			"sandbox": {
				document: `{"sandbox": {"gvisorr": true}}`,
				wantErr: "sandbox.gvisorr: unknown property (supported: audio, files, gui, gvisor, hostname, paths, unpriv_user_ns, user, " +
					"virtuser, workdir)",
			},
			"case matters": {
				document: `{"Run": {}}`,
				wantErr:  "Run: unknown property (supported: chain, network, run, sandbox)",
			},
		})
	})
	t.Run("wrong_type", testWrongTypes)
	t.Run("no_side_effects", testNoSideEffects)
	t.Run("types", func(t *testing.T) {
		// This profile contains every type of value, nested in every way that profiles support.
		parseTest{
			document: `{
				"network": {
					"chain": [{"type": "tor", "timeout": 1.5, "tor_args": ["a", "b"]}],
					"routes": ["192.0.2.0/24"],
					"kill_switch": false,
					"outbound_interface": null
				},
				"sandbox": {"virtuser": {"name": "a"}, "paths": {"bind": [["/b", "/c"], ["/d", "/e"]]}},
				"run": {"command": ["f", "\u00e4\n"], "quiet": true}
			}`,
			change: func(c *Config) {
				tor := defaultTor()
				tor.Timeout, tor.Args = 1500*time.Millisecond, []string{"a", "b"}
				c.Network.Chain, c.Network.Routes = []hops.Hop{tor}, prefixes("192.0.2.0/24")
				c.Network.DisableKillSwitch = true
				c.Sandbox.VirtualUser = &VirtualUser{Name: "a", Skeleton: "/etc/skel"}
				c.Sandbox.Paths = &Paths{Mode: PathModeAppend, Bind: []BindMount{{"/b", "/c"}, {"/d", "/e"}}}
				c.Run = Run{Command: []string{"f", "ä\n"}, Quiet: true}
			},
		}.run(t)
	})
	t.Run("malformed", func(t *testing.T) {
		runParseTests(t, map[string]parseTest{
			"empty":     {document: "", wantErr: "the document is empty"},
			"syntax":    {document: "{\n  chain: []\n}", wantErr: "invalid JSON in line 2, column 3: invalid character 'c' at start of value"},
			"duplicate": {document: "{\"run\": {},\n \"run\": {}}", wantErr: `invalid JSON in line 2, column 2: the property "run" appears more than once`},
			"comma":     {document: " \r\n\t{\"run\": {},}", wantErr: "invalid JSON in line 2, column 12: invalid character ',' at start of value"},
			"array":     {document: `[]`, wantErr: "must be an object, not an array"},
			"null":      {document: `null`, wantErr: "must be an object, not null"},
			"YAML": {document: "run:\n  command: [a\n", wantErr: "invalid YAML in line 3, column 1: did not find expected ',' or ']'; a string " +
				"that contains one of ,[]{} may need quotes (while parsing a flow sequence that starts in line 2, column 12)"},
			"no value": {document: "network:\n  bridge:\n", wantErr: "invalid YAML in line 2, column 10: the value is missing; a string that " +
				"starts with one of #&!|> needs quotes, and an object without properties is {}"},
			"password": {document: "chain:\n- {type: ssh, destination: a, password: *secret}", wantErr: "invalid YAML in line 2, column 41: " +
				`there is no anchor with this name; a string that starts with "*" needs quotes`},
		})
	})
	t.Run("yaml", func(t *testing.T) {
		proxy := func(address, password string) *hops.SOCKS {
			return &hops.SOCKS{Address: netip.MustParseAddrPort(address), Username: "anna", Password: password, Version: 5}
		}
		runParseTests(t, map[string]parseTest{
			"comments and strings": {
				document: `
# This is a comment.
chain:
  - type: socks # So is this.
    address: 192.0.2.1:1080
    username: anna
    password: 'it''s: 100% #1'
sandbox:
  hostname: "yes"
  paths: {bind: [[/mnt, /home/you/a b]]}
run:
  quiet: true
  command: |
    echo "a: b" # Not a comment for pallium.
    curl https://example.com
`,
				change: func(c *Config) {
					c.Network.Chain = []hops.Hop{proxy("192.0.2.1:1080", "it's: 100% #1")}
					c.Sandbox.Hostname = "yes"
					c.Sandbox.Paths = &Paths{Mode: PathModeAppend, Bind: []BindMount{{"/mnt", "/home/you/a b"}}}
					c.Run.Command = []string{"/bin/sh", "-c", "echo \"a: b\" # Not a comment for pallium.\ncurl https://example.com\n"}
					c.Run.Quiet = true
				},
			},
			"aliases": {
				document: `
network:
  chain:
    - &first
      type: socks
      address: 192.0.2.1:1080
      username: anna
      password: &password "1234"
    - <<: *first
      address: 192.0.2.2:1080
    - {type: socks, address: "192.0.2.3:1080", username: anna, password: *password}
`,
				change: func(c *Config) {
					c.Network.Chain = []hops.Hop{proxy("192.0.2.1:1080", "1234"), proxy("192.0.2.2:1080", "1234"), proxy("192.0.2.3:1080", "1234")}
				},
			},
			"mistakes": {
				document: "chain:\n- type: socks\n  address: 192.0.2.1\n  username: anna\n  password: 1234\nsandbx:\n  gvisor: yes\nrun:\n  quiet: yes\n",
				wantErr: "\n  chain[0].password: must be a string, not a number\n" +
					"  sandbx: unknown property (supported: chain, network, run, sandbox)\n" +
					"  run.quiet: must be true or false, not a string",
			},
		})
	})
	t.Run("all_mistakes", func(t *testing.T) {
		parseTest{
			document: `{"run": {"command": 1, "quiet": "no"}, "sandbox": {"hostname": "a b"}, "network": {"routes": "all"}}`,
			wantErr: "\n  run.command: must be a string or an array of strings, not a number\n" +
				"  run.quiet: must be true or false, not a string\n" +
				"  sandbox.hostname: \"a b\" is not a valid host name: it can have up to 64 bytes and must not contain spaces\n" +
				"  network.routes: must be an array, not a string",
		}.run(t)
	})
}

// testWrongTypes tries every type of value for every property.
func testWrongTypes(t *testing.T) {
	t.Setenv("SHELL", testShell)

	// Each document contains one property, whose value is replaced. The second field lists the types that are valid.
	properties := []struct{ document, valid string }{
		{`{"network": %s}`, "object"},
		{`{"network": {"chain": %s}}`, "array"},
		{`{"network": {"bridge": %s}}`, "null object"},
		{`{"network": {"bridge": {"name": %s}}}`, "null string"},
		{`{"network": {"bridge": {"dhcp": %s}}}`, "boolean"},
		{`{"network": {"bridge": {"routes": %s}}}`, "null array"},
		{`{"network": {"bridge": {"eth_bridge": %s}}}`, "null"}, // An object needs devices.
		{`{"network": {"bridge": {"eth_bridge": {"devices": ["eth0"], "name": %s}}}}`, "null string"},
		{`{"network": {"bridge": {"eth_bridge": {"devices": %s}}}}`, ""}, // An array needs an element.
		{`{"network": {"bridge": {"reserved_bypass": %s}}}`, "boolean"},
		{`{"network": {"routes": %s}}`, "null array"},
		{`{"network": {"kill_switch": %s}}`, "boolean"},
		{`{"network": {"outbound_interface": %s}}`, "null string"},
		{`{"network": {"force_slirp": %s}}`, "boolean"},
		{`{"network": {"slirp_backend": %s}}`, ""}, // Only some strings are valid.
		{`{"network": {"port_forwarding": %s}}`, "object"},
		{`{"network": {"port_forwarding": {"local": %s}}}`, "array"},
		{`{"chain": %s}`, "array"},
		{`{"run": %s}`, "object"},
		{`{"run": {"command": %s}}`, "null string"}, // An array needs an element.
		{`{"run": {"quiet": %s}}`, "boolean"},
		{`{"sandbox": %s}`, "object"},
		{`{"sandbox": {"virtuser": %s}}`, "string"}, // An object needs a name.
		{`{"sandbox": {"virtuser": {"name": %s}}}`, "string"},
		{`{"sandbox": {"virtuser": {"name": "a", "skeleton": %s}}}`, "null string"}, // Only one boolean is valid.
		{`{"sandbox": {"paths": %s}}`, "object"},
		{`{"sandbox": {"files": %s}}`, "object"},
		{`{"sandbox": {"paths": {"mode": %s}}}`, ""}, // Only two strings are valid.
		{`{"sandbox": {"paths": {"blacklist": %s}}}`, "array"},
		{`{"sandbox": {"paths": {"whitelist": %s}}}`, "array"},
		{`{"sandbox": {"paths": {"bind": %s}}}`, "array"},
		{`{"sandbox": {"paths": {"fsmount": %s}}}`, "array"},
		{`{"sandbox": {"gui": %s}}`, "boolean"}, // Only two strings are valid.
		{`{"sandbox": {"audio": %s}}`, "boolean"},
		{`{"sandbox": {"gvisor": %s}}`, "boolean"},
		{`{"sandbox": {"unpriv_user_ns": %s}}`, "boolean"},
		{`{"sandbox": {"workdir": %s}}`, "null string"},
		{`{"sandbox": {"hostname": %s}}`, "string"},
		{`{"sandbox": {"user": %s}}`, "string"},

		{`{"chain": [{"type": %s}]}`, ""}, // Only some strings are valid.
		{`{"chain": [{"type": "dummy", "dns": %s}]}`, "array"},
		{`{"chain": [{"type": "dummy", "quiet": %s}]}`, "null boolean"},
		{`{"chain": [{"type": "openvpn", "config": %s}]}`, "string"},
		{`{"chain": [{"type": "openvpn", "config": "a", "username": %s}]}`, "null string"},
		{`{"chain": [{"type": "openvpn", "config": "a", "password": %s}]}`, "null string"},
		{`{"chain": [{"type": "openvpn", "config": "a", "timeout": %s}]}`, "number"},
		{`{"chain": [{"type": "openvpn", "config": "a", "openvpn_path": %s}]}`, "string"},
		{`{"chain": [{"type": "socks", "address": %s}]}`, ""}, // Only IP addresses are valid.
		{`{"chain": [{"type": "socks", "address": "1.2.3.4", "username": %s}]}`, "null string"},
		{`{"chain": [{"type": "socks", "address": "1.2.3.4", "username": "a", "password": %s}]}`, "null string"},
		{`{"chain": [{"type": "socks", "address": "1.2.3.4", "tun2socks_path": %s}]}`, "string"},
		{`{"chain": [{"type": "socks", "address": "1.2.3.4", "version": %s}]}`, "number"},
		{`{"chain": [{"type": "http", "address": %s}]}`, ""}, // Only IP addresses are valid.
		{`{"chain": [{"type": "http", "address": "1.2.3.4", "username": %s}]}`, "null string"},
		{`{"chain": [{"type": "http", "address": "1.2.3.4", "username": "a", "password": %s}]}`, "null string"},
		{`{"chain": [{"type": "http", "address": "1.2.3.4", "tun2socks_path": %s}]}`, "string"},
		{`{"chain": [{"type": "tor", "timeout": %s}]}`, "number"},
		{`{"chain": [{"type": "tor", "circuit_build_timeout": %s}]}`, "number"},
		{`{"chain": [{"type": "tor", "builtin_dns": %s}]}`, "boolean"},
		{`{"chain": [{"type": "tor", "onion_support": %s}]}`, "boolean"},
		{`{"chain": [{"type": "tor", "user": %s}]}`, "null string"},
		{`{"chain": [{"type": "tor", "tor_args": %s}]}`, "null array"},
		{`{"chain": [{"type": "tor", "tor_path": %s}]}`, "string"},
		{`{"chain": [{"type": "ssh", "destination": %s}]}`, "string"},
		{`{"chain": [{"type": "ssh", "destination": "a", "user": %s}]}`, "null string"},
		{`{"chain": [{"type": "ssh", "destination": "a", "ssh_args": %s}]}`, "null array"},
		{`{"chain": [{"type": "ssh", "destination": "a", "timeout": %s}]}`, "number"},
		{`{"chain": [{"type": "wireguard", "config": %s}]}`, "string"},
		{`{"chain": [{"type": "script", "path": %s}]}`, "string"}, // An array needs an element.
		{`{"chain": [{"type": "script", "path": "a", "interface": %s}]}`, "string"},
		{`{"chain": [{"type": "script", "path": "a", "variable": %s}]}`, "string number boolean"},
		{`{"chain": [{"type": "ppp", "provider": %s}]}`, "string"},
		{`{"chain": [{"type": "ppp", "device": %s}]}`, "null string"},
		{`{"chain": [{"type": "ppp", "timeout": %s}]}`, "number"},
	}
	samples := map[string]string{
		"null": `null`, "boolean": `true`, "number": `5`, "string": `"text"`, "array": `[]`, "object": `{}`,
	}

	covered := make(map[string]bool)
	for _, property := range properties {
		// The replaced value is the one at the end of the document, so its location consists of all names before it.
		location := locationOfPlaceholder(t, property.document)
		covered[location] = true
		for kind, sample := range samples {
			document := fmt.Sprintf(property.document, sample)
			_, err := Parse([]byte(document))
			if strings.Contains(property.valid, kind) {
				if err != nil {
					t.Errorf("%s: unexpected error: %v", document, err)
				}
				continue
			}
			if err == nil || !strings.HasPrefix(err.Error(), "invalid profile: "+location) {
				t.Errorf("%s: got the error %q, want one for %s", document, err, location)
			}
		}
	}

	// Make sure that no property is missing above. The messages about unknown properties list the known ones.
	for _, document := range []string{
		`{"?": 0}`, `{"network": {"?": 0}}`, `{"network": {"bridge": {"?": 0}}}`,
		`{"network": {"bridge": {"eth_bridge": {"devices": ["eth0"], "?": 0}}}}`, `{"network": {"port_forwarding": {"?": 0}}}`,
		`{"run": {"?": 0}}`, `{"sandbox": {"?": 0}}`, `{"sandbox": {"virtuser": {"name": "a", "?": 0}}}`,
		`{"chain": [{"type": "dummy", "?": 0}]}`, `{"chain": [{"type": "openvpn", "config": "a", "?": 0}]}`,
		`{"chain": [{"type": "socks", "address": "1.2.3.4", "?": 0}]}`, `{"chain": [{"type": "http", "address": "1.2.3.4", "?": 0}]}`,
		`{"chain": [{"type": "tor", "?": 0}]}`, `{"chain": [{"type": "ssh", "destination": "a", "?": 0}]}`,
		`{"chain": [{"type": "wireguard", "config": "a", "?": 0}]}`, `{"chain": [{"type": "ppp", "?": 0}]}`,
	} {
		_, err := Parse([]byte(document))
		location, rest, ok := strings.Cut(strings.TrimPrefix(fmt.Sprint(err), "invalid profile: "), `["?"]: unknown property (supported: `)
		if !ok {
			t.Errorf("%s: got the error %q, want one about the property", document, err)
			continue
		}
		for name := range strings.SplitSeq(strings.TrimSuffix(rest, ")"), ", ") {
			if location != "" && !strings.HasSuffix(location, ".") {
				name = "." + name
			}
			if !covered[location+name] {
				t.Errorf("no test for the property %s", location+name)
			}
		}
	}
}

// locationOfPlaceholder returns the location of %s in a document.
func locationOfPlaceholder(t *testing.T, document string) string {
	t.Helper()
	// An unknown object in place of the placeholder would cause an error with the location of the object. Reading the
	// document as a generic value is more reliable.
	var value any
	if err := json.Unmarshal([]byte(fmt.Sprintf(document, `"%s"`)), &value); err != nil {
		t.Fatal(err)
	}
	var find func(value any, location string) string
	find = func(value any, location string) string {
		switch value := value.(type) {
		case string:
			if value == "%s" {
				return location
			}
		case map[string]any:
			for name, child := range value {
				if found := find(child, strings.TrimPrefix(location+"."+name, ".")); found != "" {
					return found
				}
			}
		case []any:
			for i, child := range value {
				if found := find(child, fmt.Sprintf("%s[%d]", location, i)); found != "" {
					return found
				}
			}
		}
		return ""
	}
	return find(value, "")
}

// testNoSideEffects makes sure that reading a profile neither starts programs nor writes files.
func testNoSideEffects(t *testing.T) {
	root := t.TempDir()
	programs := filepath.Join(root, "programs")
	untouched := map[string]string{ // directories by the variable that contains them
		"HOME": filepath.Join(root, "home"), "TMPDIR": filepath.Join(root, "tmp"),
		"XDG_RUNTIME_DIR": filepath.Join(root, "run"),
	}
	started := filepath.Join(untouched["HOME"], "started")
	if err := os.Mkdir(programs, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, program := range []string{"xpra", "tor", "openvpn", "ssh", "tun2socks", "slirpnetstack", "slirp4netns", "runsc"} {
		script := "#!/bin/sh\necho \"$0\" >> '" + started + "'\n"
		if err := os.WriteFile(filepath.Join(programs, program), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", programs+":"+os.Getenv("PATH"))
	for variable, directory := range untouched {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(variable, directory)
	}

	profile := filepath.Join(root, "profile.json")
	document := `{
		"network": {
			"chain": [{"type": "tor"}, {"type": "openvpn", "config": "/does/not/exist"}, {"type": "ssh", "destination": "a"}],
			"bridge": {"dhcp": true}
		},
		"sandbox": {"gui": true, "audio": true, "gvisor": true, "virtuser": "john", "paths": {"whitelist": ["/usr"]}},
		"run": {"command": "touch ` + started + `"}
	}`
	if err := os.WriteFile(profile, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(profile); err != nil {
		t.Fatal(err)
	}
	for variable, directory := range untouched {
		entries, err := os.ReadDir(directory)
		if err != nil || len(entries) > 0 {
			t.Errorf("the directory in %s has changed: %v, %v", variable, entries, err)
		}
	}
}

func TestLoad(t *testing.T) {
	t.Setenv("SHELL", testShell)
	t.Chdir(t.TempDir())
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("relative path", func(t *testing.T) {
		path := write("a profile.json", `{"run": {"quiet": true}}`)
		profile, err := Load("./x/../a profile.json")
		if err != nil {
			t.Fatal(err)
		}
		if !profile.Config.Run.Quiet {
			t.Error("the configuration is wrong")
		}
		if profile.Path() != path || profile.Location() != "file://"+path {
			t.Errorf("got the path %q and the location %q, want %q and the same with file://",
				profile.Path(), profile.Location(), path)
		}
	})
	t.Run("invalid file", func(t *testing.T) {
		path := write("invalid.json", `{"run": {"command": 1, "quiet": 2}}`)
		_, err := Load("invalid.json")
		want := "invalid profile " + path + ":\n  run.command: must be a string or an array of strings, not a number\n" +
			"  run.quiet: must be true or false, not a number"
		if err == nil || err.Error() != want {
			t.Errorf("got the error %q, want %q", err, want)
		}
		var invalid *InvalidError
		if !errors.As(err, &invalid) || invalid.Path != path {
			t.Errorf("got %#v, want an InvalidError for %s", err, path)
		}
	})
	t.Run("format", func(t *testing.T) {
		documents := map[string]string{
			"JSON": " \r\n\t{\"run\": {\"command\": [\"a\"]}}\n", "YAML": "# {}\nrun: {command: [a]}\n", "YAML with braces": "{run: {command: [a]}}",
		}
		all, withoutExtension := []string{"JSON", "YAML", "YAML with braces"}, []string{"JSON", "YAML"}
		for name, valid := range map[string][]string{
			"a.yml": all, "a.yaml": all, "a.json.yml": all, "a.json": {"JSON"}, "a.yml.json": {"JSON"},
			"a": withoutExtension, "a.txt": withoutExtension, "a.YML": withoutExtension, "yml": withoutExtension,
		} {
			for format, document := range documents {
				path := write(name, document)
				profile, err := Load(path)
				if slices.Contains(valid, format) {
					if err != nil || !slices.Equal(profile.Config.Run.Command, []string{"a"}) {
						t.Errorf("%s in %s: got %+v, %v", format, name, profile, err)
					}
				} else if err == nil || !strings.HasPrefix(err.Error(), "invalid profile "+path+": invalid JSON in line 1, column ") {
					t.Errorf("%s in %s: got the error %v", format, name, err)
				}
			}
		}
	})
	t.Run("missing file", func(t *testing.T) {
		_, err := Load("missing.json")
		want := "cannot read the profile: open " + directory + "/missing.json: no such file or directory"
		if !errors.Is(err, os.ErrNotExist) || err.Error() != want {
			t.Errorf("got the error %q, want %q", err, want)
		}
	})
	t.Run("directory", func(t *testing.T) {
		if _, err := Load("."); err == nil || !strings.Contains(err.Error(), "is a directory") {
			t.Errorf("got the error %v, want one that says that it is a directory", err)
		}
	})
}

func TestNew(t *testing.T) {
	t.Setenv("SHELL", testShell)
	t.Run("empty", func(t *testing.T) {
		profile, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(profile.Config, emptyConfig()) {
			t.Errorf("got %s, want %s", dump(t, profile.Config), dump(t, emptyConfig()))
		}
		if profile.Path() != "" {
			t.Errorf("got the path %q, want none", profile.Path())
		}
	})
	t.Run("location", func(t *testing.T) {
		locations := make(map[string]bool)
		for range 10 {
			profile, err := New(Config{})
			if err != nil {
				t.Fatal(err)
			}
			if want := fmt.Sprintf("mem://%d/", os.Getpid()); !strings.HasPrefix(profile.Location(), want) {
				t.Errorf("got the location %q, want the prefix %q", profile.Location(), want)
			}
			locations[profile.Location()] = true
		}
		if len(locations) != 10 {
			t.Errorf("got only %d different locations for 10 profiles", len(locations))
		}
	})
	t.Run("caller's configuration", func(t *testing.T) {
		create := func() Config {
			return Config{
				Network: Network{Chain: []hops.Hop{&hops.Tor{}}, Bridge: &Bridge{}},
				Sandbox: Sandbox{VirtualUser: &VirtualUser{Name: "a"}, Paths: &Paths{}},
			}
		}
		config := create()
		if _, err := New(config); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(config, create()) {
			t.Errorf("the configuration has changed to %s", dump(t, config))
		}
	})
	t.Run("invalid", func(t *testing.T) {
		invalid := netip.PrefixFrom(netip.MustParseAddr("10.0.0.1"), 8)
		_, err := New(Config{
			Network: Network{
				Chain:             []hops.Hop{&hops.SOCKS{}, nil},
				Bridge:            &Bridge{Name: "/", Routes: []netip.Prefix{invalid}, EthernetBridge: &EthernetBridge{}},
				Routes:            []netip.Prefix{{}},
				OutboundInterface: ".",
				SlirpBackend:      "passt",
				PortForwarding: PortForwarding{Local: []LocalForward{
					{Protocol: "TCP"},
					{Protocol: "tcp", Host: netip.MustParseAddrPort("[::1]:1"), Guest: netip.MustParseAddrPort("10.0.0.1:1")},
					{Protocol: "tcp", Host: netip.MustParseAddrPort("127.0.0.1:1"), Guest: netip.MustParseAddrPort("10.0.0.1:0")},
				}},
			},
			Sandbox: Sandbox{
				VirtualUser: &VirtualUser{},
				Paths:       &Paths{Mode: "a", Blacklist: []string{""}, Bind: make([]BindMount, 1), FSMount: make([]FSMount, 1)},
				GUI:         "x11",
				Hostname:    " ",
			},
			Run: Run{Command: []string{}},
		})
		want := `invalid profile:
  network.routes[0]: the network is invalid
  network.outbound_interface: "." is not a valid interface name
  network.slirp_backend: must be "embedded", "external", "slirpnetstack" or "slirp4netns"
  network.port_forwarding.local[0]: the protocol must be tcp or udp, not "TCP"
  network.port_forwarding.local[1]: [::1]:1 is not an IPv4 address with a port
  network.port_forwarding.local[2]: 10.0.0.1:0 is not an IPv4 address with a port
  network.chain[0]: the property "address" is required
  network.chain[1]: must not be empty
  network.bridge.name: "/" is not a valid interface name
  network.bridge.routes[0]: 10.0.0.1/8 is not the address of a network; the network that contains it is 10.0.0.0/8
  network.bridge.eth_bridge.devices: must contain at least one network interface
  sandbox.virtuser: the property "name" is required
  sandbox.paths.mode: must be "append" or "base"
  sandbox.paths.blacklist[0]: "" is not an absolute path
  sandbox.paths.bind[0][0]: "" is not an absolute path
  sandbox.paths.bind[0][1]: must not be empty
  sandbox.paths.fsmount[0][0]: "" is not an absolute path
  sandbox.paths.fsmount[0][1]: must not be empty
  sandbox.gui: must be "xpra" or "expose"
  sandbox.hostname: " " is not a valid host name: it can have up to 64 bytes and must not contain spaces
  run.command: must contain a program`
		if err == nil || err.Error() != want {
			t.Errorf("got the error\n%v\nwant\n%s", err, want)
		}
	})
}
