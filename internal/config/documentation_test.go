package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/test/docs"
)

// repository is the path of the root directory of the repository.
const repository = "../.."

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(repository, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// readSections returns the parts of the documentation.
func readSections(t *testing.T) []docs.Section {
	t.Helper()
	sections, err := docs.Read(repository)
	if err != nil {
		t.Fatal(err)
	}
	return sections
}

// hardenedBrowser is the configuration of an example that appears twice.
func hardenedBrowser(c *Config) {
	c.Sandbox.GVisor, c.Sandbox.GUI, c.Sandbox.Audio = true, GUIXpra, true
	c.Sandbox.VirtualUser = &VirtualUser{Name: "browser", Skeleton: "/etc/skel"}
	c.Sandbox.Paths = &Paths{
		Mode: PathModeAppend, Bind: []BindMount{{"/home/browser/Downloads", "/home/you/Downloads"}},
	}
	c.Run.Command = []string{"/bin/sh", "-c", "chromium"}
}

// globalSection is the part of the documentation that describes the global configuration.
const globalSection = "doc/overview.md: Settings for all users"

// TestDocumentedGlobal makes sure that the example of the global configuration works.
func TestDocumentedGlobal(t *testing.T) {
	document, err := docs.Profile(repository, globalSection)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "global.json")
	if err := os.WriteFile(path, []byte(document), 0o644); err != nil {
		t.Fatal(err)
	}
	want := Global{Programs: map[string]string{"openvpn": "/opt/openvpn/sbin/openvpn", "tun2socks": "tun2socks-linux-amd64"}}
	if got, err := loadGlobal(path, uint32(os.Getuid())); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v (%v), want %+v", got, err, want)
	}
}

// TestDocumentedProfiles makes sure that every profile in the documentation works and has the described meaning.
func TestDocumentedProfiles(t *testing.T) {
	expected := map[string]func(*Config){
		"doc/overview.md: File formats": func(c *Config) {
			c.Network.Chain = []hops.Hop{defaultTor(), &hops.SOCKS{
				Address: netip.MustParseAddrPort("192.0.2.1:1080"), Username: "jane.doe", Password: "#1234", Version: 5,
			}}
			c.Run.Command = []string{"/bin/sh", "-c", "firefox"}
		},
		"doc/overview.md: DNS servers": func(c *Config) {
			servers := []hops.DNSServer{
				{Address: netip.MustParseAddrPort("9.9.9.9:53")}, {Address: netip.MustParseAddrPort("[2620:fe::fe]:53")},
			}
			c.Network.Chain = []hops.Hop{&hops.SOCKS{
				Options: hops.Options{DNS: servers}, Address: netip.MustParseAddrPort("192.0.2.1:1080"), Version: 5,
			}}
		},
		"doc/overview.md: PPP": func(c *Config) {
			c.Network.Chain = []hops.Hop{&hops.PPP{Provider: "provider", Timeout: 60e9}}
		},
		"doc/overview.md: Script": func(c *Config) {
			c.Network.Chain = []hops.Hop{&hops.Script{
				Command: []string{"/etc/pallium/scripts/openconnect"}, Interface: "tun0",
				Variables: map[string]string{"destination": "vpn.example.com", "username": "john.doe"},
			}}
		},
		"doc/overview.md: Port forwarding": func(c *Config) {
			c.Network.PortForwarding.Local = []LocalForward{{
				Protocol: "tcp",
				Host:     netip.MustParseAddrPort("127.0.0.1:8080"), Guest: netip.MustParseAddrPort("127.0.0.1:8000"),
			}}
			c.Run.Command = []string{"/bin/sh", "-c", "python3 -m http.server 8000"}
		},
		"doc/overview.md: Access to the host": func(c *Config) {
			servers := []hops.DNSServer{{Address: netip.MustParseAddrPort("9.9.9.9:53")}}
			c.Network.Chain = []hops.Hop{&hops.Dummy{Options: hops.Options{DNS: servers}}}
		},
		"doc/overview.md: File System": func(c *Config) {
			c.Sandbox.Paths = &Paths{
				Mode: PathModeAppend, Whitelist: []string{"/home/you/project", "/dev/video*"}, Blacklist: []string{"/etc/ssh"},
				Bind: []BindMount{{"/mnt", "/home/you/Downloads"}},
			}
		},
		"doc/overview.md: gVisor": func(c *Config) {
			c.Sandbox.GVisor, c.Sandbox.VirtualUser = true, &VirtualUser{Name: "browser", Skeleton: "/etc/skel"}
		},
		"doc/overview.md: Real Users": func(c *Config) {
			c.Sandbox.User, c.Sandbox.VirtualUser = "john", &VirtualUser{Name: "browser", Skeleton: "/etc/skel"}
		},
		"doc/overview.md: Bridging": func(c *Config) {
			c.Network.Chain = []hops.Hop{defaultTor()}
			c.Network.Bridge = &Bridge{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
		},
		"doc/overview.md: Connecting network interfaces": func(c *Config) {
			c.Network.Chain = []hops.Hop{defaultTor()}
			c.Network.Bridge = &Bridge{DHCP: true, EthernetBridge: &EthernetBridge{Devices: []string{"tap0"}}}
		},
		"README.md: Hardened browser": hardenedBrowser,
		"README.md: Network Chaining": func(c *Config) {
			c.Sandbox.GUI, c.Sandbox.Audio = GUIXpra, true
			c.Sandbox.VirtualUser = &VirtualUser{Name: "janedoe", Skeleton: "/etc/skel"}
			c.Network.Chain = []hops.Hop{
				&hops.SOCKS{
					Address:  netip.MustParseAddrPort("10.8.0.3:1080"),
					Username: "jane.doe", Password: "pass1234",
					Version: 5,
				},
				defaultTor(),
				&hops.OpenVPN{Config: "/path/to/conf.ovpn", Timeout: 60e9},
			}
			c.Run.Command = []string{"/bin/sh", "-c", "firefox"}
		},
		"README.md: GUI Commands and Audio": func(c *Config) {
			c.Sandbox.GUI, c.Sandbox.Audio = GUIXpra, true
			c.Sandbox.VirtualUser = &VirtualUser{Name: "browser", Skeleton: "/etc/skel"}
			c.Run.Command = []string{"/bin/sh", "-c", "firefox"}
		},
		"doc/examples.md: Virtual users": func(c *Config) {
			c.Sandbox.Paths = &Paths{Mode: PathModeAppend, Bind: []BindMount{{"/mnt", "/home/you/Downloads"}}}
			c.Sandbox.VirtualUser = &VirtualUser{Name: "johndoe", Skeleton: "/etc/skel"}
		},
		"doc/examples.md: Unprivileged Zoom sandbox": func(c *Config) {
			c.Sandbox.GUI, c.Sandbox.Audio = GUIXpra, true
			c.Sandbox.VirtualUser = &VirtualUser{Name: "zoom", Skeleton: "/etc/skel"}
			c.Sandbox.Paths = &Paths{Mode: PathModeAppend, Whitelist: []string{"/opt/zoom", "/dev/video*"}}
			c.Run.Command = []string{"/bin/sh", "-c", "zoom"}
		},
		"doc/examples.md: Hardened browser": hardenedBrowser,
		"doc/examples.md: Browser with another IP address": func(c *Config) {
			c.Network.Chain = []hops.Hop{&hops.PPP{Provider: "provider", Device: "eth0", Timeout: 60e9}}
			c.Sandbox.User = "you"
			c.Run.Command = []string{"/bin/sh", "-c", `chromium --user-data-dir="$(mktemp -d)"`}
		},
		"doc/examples.md: Running a BitTorrent client behind a VPN": func(c *Config) {
			c.Network.Chain = []hops.Hop{&hops.OpenVPN{Config: "/home/you/openvpn.ovpn", Timeout: 60e9}}
			c.Run.Command = []string{"/bin/sh", "-c", "transmission-gtk"}
		},
		"doc/examples.md: Running a virtual machine behind Tor": func(c *Config) {
			c.Network.Chain = []hops.Hop{defaultTor()}
			c.Network.Bridge = &Bridge{Name: "torbr", DHCP: true}
		},
	}
	for _, section := range readSections(t) {
		if section.Name == globalSection {
			continue
		}
		change, ok := expected[section.Name]
		delete(expected, section.Name)
		if want := len(section.Profiles) > 0; ok != want {
			t.Errorf("%s: found %d profiles, but there is a test: %v", section.Name, len(section.Profiles), ok)
			continue
		}
		for _, document := range section.Profiles { // If there are several ones, they are the same profile in different formats.
			t.Run(section.Name, func(t *testing.T) { parseTest{document: document, change: change}.run(t) })
		}
	}
	for name := range expected {
		t.Errorf("%s: the section does not exist", name)
	}
}

// TestDocumentedProperties makes sure that the tables of the documentation contain exactly the properties that exist.
func TestDocumentedProperties(t *testing.T) {
	const script, general = "doc/overview.md: Script", "doc/overview.md: General properties for hops"
	// Each document contains the unknown property "?". The error about it lists all known ones.
	documents := map[string]string{
		script:                                           "", // It gets all unknown properties, so there is no error.
		"doc/overview.md: Profiles":                      `{"?": 0}`,
		general:                                          `{"chain": [{"type": "dummy", "?": 0}]}`,
		"doc/overview.md: OpenVPN":                       `{"chain": [{"type": "openvpn", "config": "a", "?": 0}]}`,
		"doc/overview.md: SOCKS":                         `{"chain": [{"type": "socks", "address": "192.0.2.1", "?": 0}]}`,
		"doc/overview.md: HTTP":                          `{"chain": [{"type": "http", "address": "192.0.2.1", "?": 0}]}`,
		"doc/overview.md: SSH":                           `{"chain": [{"type": "ssh", "destination": "a", "?": 0}]}`,
		"doc/overview.md: Tor":                           `{"chain": [{"type": "tor", "?": 0}]}`,
		"doc/overview.md: WireGuard":                     `{"chain": [{"type": "wireguard", "config": "a", "?": 0}]}`,
		"doc/overview.md: PPP":                           `{"chain": [{"type": "ppp", "?": 0}]}`,
		"doc/overview.md: Network":                       `{"network": {"?": 0}}`,
		"doc/overview.md: Sandbox":                       `{"sandbox": {"?": 0}}`,
		"doc/overview.md: Virtual Users":                 `{"sandbox": {"virtuser": {"name": "a", "?": 0}}}`,
		"doc/overview.md: File System":                   `{"sandbox": {"paths": {"?": 0}}}`,
		"doc/overview.md: Bridging":                      `{"network": {"bridge": {"?": 0}}}`,
		"doc/overview.md: Connecting network interfaces": `{"network": {"bridge": {"eth_bridge": {"devices": ["a"], "?": 0}}}}`,
		"doc/overview.md: Commands":                      `{"run": {"?": 0}}`,
	}
	// The text of the documentation mentions these properties in another place than the table of the section.
	elsewhere := map[string][]string{
		general:                    {"type"},
		"doc/overview.md: Network": {"bridge", "chain"},
		"doc/overview.md: Sandbox": {"files"},
	}
	sections := readSections(t)
	for _, section := range sections {
		if section.Name == general {
			for name, document := range documents {
				if strings.HasPrefix(document, `{"chain": `) && name != general {
					elsewhere[name] = section.Properties // Every hop has them.
				}
			}
		}
	}
	for _, section := range sections {
		document, ok := documents[section.Name]
		delete(documents, section.Name)
		if ok != (len(section.Properties) > 0) {
			t.Errorf("%s: found the properties %q, but there is a test: %v", section.Name, section.Properties, ok)
			continue
		}
		if !ok {
			continue
		}
		if section.Name == script {
			for _, property := range section.Properties {
				// Only the unknown ones can have any type.
				if _, err := Parse([]byte(`{"chain": [{"type": "script", "path": "a", "` + property + `": 0}]}`)); err == nil {
					t.Errorf("%s: the property %q is unknown", section.Name, property)
				}
			}
			continue
		}
		_, err := Parse([]byte(document))
		_, list, _ := strings.Cut(fmt.Sprint(err), "unknown property (supported: ")
		if list, ok = strings.CutSuffix(list, ")"); !ok {
			t.Errorf("%s: got the error %v, want a list of the supported properties", section.Name, err)
			continue
		}
		known := strings.Split(list, ", ")
		for _, property := range section.Properties {
			if !slices.Contains(known, property) {
				t.Errorf("%s: the property %q is unknown", section.Name, property)
			}
		}
		for _, property := range known {
			if !slices.Contains(section.Properties, property) && !slices.Contains(elsewhere[section.Name], property) {
				t.Errorf("%s: the property %q is not documented", section.Name, property)
			}
		}
	}
	for name := range documents {
		t.Errorf("%s: the section does not exist", name)
	}
}

// TestOtherExamples covers the profiles outside of the documentation.
func TestOtherExamples(t *testing.T) {
	_, script, _ := strings.Cut(readFile(t, "extra/scripts/openconnect"), "could look as follows:\n#\n")
	comment, _, _ := strings.Cut(script, "\n#\n# Items are passed")

	runParseTests(t, map[string]parseTest{
		"extra/profiles/tor.json": {
			document: readFile(t, "extra/profiles/tor.json"),
			change:   func(c *Config) { c.Network.Chain = []hops.Hop{defaultTor()} },
		},
		"extra/scripts/openconnect": {
			document: regexp.MustCompile(`(?m)^# ?`).ReplaceAllString(comment, ""),
			change: func(c *Config) {
				c.Network.Chain = []hops.Hop{&hops.Script{
					Command: []string{"/etc/pallium/scripts/openconnect"}, Interface: "tun0",
					Variables: map[string]string{"destination": "server.example.com", "username": "john.doe", "foo": "bar"},
				}}
			},
		},
		"PPP with a command": {
			document: `{
				"chain": [{"type": "ppp", "device": "eth0"}],
				"run": {"command": "chromium --user-data-dir=\"$(mktemp -d)\""}
			}`,
			change: func(c *Config) {
				c.Network.Chain = []hops.Hop{&hops.PPP{Provider: "provider", Device: "eth0", Timeout: 60e9}}
				c.Run.Command = []string{"/bin/sh", "-c", `chromium --user-data-dir="$(mktemp -d)"`}
			},
		},
		// The section "Debugging network traffic" in doc/examples.md passes this profile to the standard input.
		"empty profile": {document: "{}\n"},
	})
}
