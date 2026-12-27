package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/hops"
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

// section is a part of a Markdown file between two headings.
type section struct {
	name       string   // the path of the file and the heading, such as "README.md: Examples"
	profiles   []string // the content of all code blocks in JSON format
	properties []string // the first column of all tables that describe properties
}

// readSections reads all Markdown files that describe pallium.
func readSections(t *testing.T) []section {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repository, "doc", "*.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("found no documentation: %v", err)
	}
	paths := []string{"README.md"}
	for _, file := range files {
		if name := filepath.Base(file); name != "porting-matrix.md" {
			paths = append(paths, filepath.Join("doc", name))
		}
	}
	tableRow := regexp.MustCompile(`^\| *(\S+) *\|`)
	var sections []section
	for _, path := range paths {
		current := &section{name: path}
		language, inBlock, inTable := "", false, false
		for line := range strings.Lines(readFile(t, path)) {
			if fence, ok := strings.CutPrefix(line, "```"); ok {
				inBlock = !inBlock
				if language = strings.TrimSpace(fence); inBlock && language == "json" {
					current.profiles = append(current.profiles, "")
				}
				continue
			}
			if inBlock {
				if language == "json" {
					current.profiles[len(current.profiles)-1] += line
				}
				continue
			}
			if heading := strings.TrimLeft(line, "#"); heading != line {
				sections = append(sections, *current)
				current = &section{name: path + ": " + strings.TrimSpace(heading)}
			}
			row := tableRow.FindStringSubmatch(line)
			switch {
			case row == nil:
				inTable = false
			case row[1] == "Name":
				inTable = true
			case inTable && !strings.HasPrefix(row[1], "-"):
				current.properties = append(current.properties, strings.Trim(row[1], "*"))
			}
		}
		if inBlock {
			t.Fatalf("%s: a code block has no end", path)
		}
		sections = append(sections, *current)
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

// TestDocumentedProfiles makes sure that every profile in the documentation works and has the described meaning.
func TestDocumentedProfiles(t *testing.T) {
	expected := map[string]func(*Config){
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
		change, ok := expected[section.name]
		delete(expected, section.name)
		if want := len(section.profiles) > 0; ok != want || len(section.profiles) > 1 {
			t.Errorf("%s: found %d profiles, but there is a test: %v", section.name, len(section.profiles), ok)
			continue
		}
		if ok {
			t.Run(section.name, func(t *testing.T) { parseTest{document: section.profiles[0], change: change}.run(t) })
		}
	}
	for name := range expected {
		t.Errorf("%s: the section does not exist", name)
	}
}

// TestDocumentedProperties makes sure that every property in the tables of the documentation is known.
func TestDocumentedProperties(t *testing.T) {
	const script = "doc/overview.md: Script"
	// Each document contains the unknown property "?". The warning or error about it lists all known ones.
	documents := map[string]string{
		script: "", // It gets all unknown properties, so there is no warning.
		"doc/overview.md: General properties for hops": `{"chain": [{"type": "dummy", "?": 0}]}`,
		"doc/overview.md: OpenVPN":                     `{"chain": [{"type": "openvpn", "config": "a", "?": 0}]}`,
		"doc/overview.md: SOCKS":                       `{"chain": [{"type": "socks", "address": "192.0.2.1", "?": 0}]}`,
		"doc/overview.md: HTTP":                        `{"chain": [{"type": "http", "address": "192.0.2.1", "?": 0}]}`,
		"doc/overview.md: SSH":                         `{"chain": [{"type": "ssh", "destination": "a", "?": 0}]}`,
		"doc/overview.md: Tor":                         `{"chain": [{"type": "tor", "?": 0}]}`,
		"doc/overview.md: WireGuard":                   `{"chain": [{"type": "wireguard", "config": "a", "?": 0}]}`,
		"doc/overview.md: PPP":                         `{"chain": [{"type": "ppp", "?": 0}]}`,
		"doc/overview.md: Network":                     `{"network": {"?": 0}}`,
		"doc/overview.md: Sandbox":                     `{"sandbox": {"?": 0}}`,
		"doc/overview.md: Virtual Users":               `{"sandbox": {"virtuser": {"name": "a", "?": 0}}}`,
		"doc/overview.md: File System":                 `{"sandbox": {"paths": {"?": 0}}}`,
		"doc/overview.md: Bridging":                    `{"network": {"bridge": {"?": 0}}}`,
	}
	for _, section := range readSections(t) {
		document, ok := documents[section.name]
		delete(documents, section.name)
		if ok != (len(section.properties) > 0) {
			t.Errorf("%s: found the properties %q, but there is a test: %v", section.name, section.properties, ok)
			continue
		}
		if !ok {
			continue
		}
		if section.name == script {
			for _, property := range section.properties {
				// Only the unknown ones can have any type.
				if _, err := Parse([]byte(`{"chain": [{"type": "script", "path": "a", "` + property + `": 0}]}`)); err == nil {
					t.Errorf("%s: the property %q is unknown", section.name, property)
				}
			}
			continue
		}
		profile, err := Parse([]byte(document))
		var message string
		switch {
		case err != nil:
			message = err.Error()
		case len(profile.Warnings) == 1:
			message = profile.Warnings[0]
		}
		_, list, ok := strings.Cut(strings.TrimSuffix(message, ")"), "(supported: ")
		if !ok {
			t.Errorf("%s: got (%+v, %v), want a list of the supported properties", section.name, profile, err)
			continue
		}
		for _, property := range section.properties {
			if !slices.Contains(strings.Split(list, ", "), property) {
				t.Errorf("%s: the property %q is unknown", section.name, property)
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
		"pallium/hops/ppp.py": {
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
