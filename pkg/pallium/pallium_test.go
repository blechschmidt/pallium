package pallium_test

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/pkg/pallium"
)

func TestLoadProfile(t *testing.T) {
	const document = `{"chain": [{"type": "tor", "user": "debian-tor"}], "sandbox": {"gvisorr": true}}`
	want := &pallium.Tor{User: "debian-tor", Timeout: 5 * time.Minute, CircuitBuildTimeout: time.Minute}
	warnings := []string{"sandbox.gvisorr: unknown property (supported: audio, files, gui, gvisor, hostname, paths, " +
		"unpriv_user_ns, virtuser, workdir)"}
	path := filepath.Join(t.TempDir(), "tor.json")
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		load func() (*pallium.Profile, error)
		path string
	}{
		"file":     {func() (*pallium.Profile, error) { return pallium.LoadProfile(path) }, path},
		"document": {func() (*pallium.Profile, error) { return pallium.ParseProfile([]byte(document)) }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			profile, err := test.load()
			if err != nil {
				t.Fatal(err)
			}
			if chain := profile.Config().Network.Chain; len(chain) != 1 || !reflect.DeepEqual(chain[0], want) {
				t.Errorf("got the chain %+v, want %+v", chain, want)
			}
			if profile.Path() != test.path {
				t.Errorf("got the path %q, want %q", profile.Path(), test.path)
			}
			if !reflect.DeepEqual(profile.Warnings(), warnings) {
				t.Errorf("got the warnings %q, want %q", profile.Warnings(), warnings)
			}
		})
	}
	t.Run("errors", func(t *testing.T) {
		if profile, err := pallium.LoadProfile(path + ".missing"); profile != nil || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("got (%v, %v) for a missing file", profile, err)
		}
		profile, err := pallium.ParseProfile([]byte(`{"run": 1}`))
		var invalid *pallium.InvalidError
		if profile != nil || !errors.As(err, &invalid) {
			t.Errorf("got (%v, %v) for an invalid profile", profile, err)
		}
	})
}

func TestNewProfile(t *testing.T) {
	// This configuration uses all types, which makes sure that the package exports them.
	created, err := pallium.NewProfile(pallium.Config{
		Network: pallium.Network{
			Chain: []pallium.Hop{
				&pallium.SOCKS{Address: netip.MustParseAddrPort("192.0.2.1:1080"), Username: "jane"},
				&pallium.HTTP{Address: netip.MustParseAddrPort("192.0.2.2:8080")},
				&pallium.Tor{DNS: []pallium.DNSServer{
					{Address: netip.MustParseAddrPort("192.0.2.3:53"), TCP: true},
				}},
				&pallium.SSH{Destination: "example.com"},
				&pallium.OpenVPN{Config: "client.ovpn"},
				&pallium.WireGuard{Config: "wg0.conf"},
				&pallium.Script{Command: []string{"connect"}, Variables: map[string]string{"server": "example.com"}},
				&pallium.PPP{Device: "eth0"},
				&pallium.Dummy{Quiet: new(true)},
			},
			Bridge: &pallium.Bridge{DHCP: true, EthernetBridge: &pallium.EthernetBridge{Devices: []string{"eth0"}}},
			PortForwarding: pallium.PortForwarding{Local: []pallium.LocalForward{{
				Protocol: "tcp", Host: netip.MustParseAddrPort("127.0.0.1:8080"), Guest: netip.MustParseAddrPort("127.0.0.1:80"),
			}}},
		},
		Sandbox: pallium.Sandbox{
			VirtualUser: &pallium.VirtualUser{Name: pallium.TemporaryUser},
			Paths: &pallium.Paths{
				Mode:    pallium.PathModeBase,
				Bind:    []pallium.BindMount{{Target: "/mnt", Source: "/home/jane"}},
				FSMount: []pallium.FSMount{{Target: "/tmp", Type: "tmpfs"}},
			},
			GUI: pallium.GUIExpose,
		},
		Run: pallium.Run{Command: pallium.ShellCommand("ls | wc -l"), Quiet: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pallium.ParseProfile([]byte(`{
		"network": {
			"chain": [
				{"type": "socks", "address": "192.0.2.1", "username": "jane"},
				{"type": "http", "address": "192.0.2.2:8080"},
				{"type": "tor", "dns": ["tcp://192.0.2.3"]},
				{"type": "ssh", "destination": "example.com"},
				{"type": "openvpn", "config": "client.ovpn"},
				{"type": "wireguard", "config": "wg0.conf"},
				{"type": "script", "path": "connect", "server": "example.com"},
				{"type": "ppp", "device": "eth0"},
				{"type": "dummy", "quiet": true}
			],
			"bridge": {"dhcp": true, "eth_bridge": {"devices": ["eth0"]}},
			"port_forwarding": {"local": ["tcp://127.0.0.1:8080:127.0.0.1:80"]}
		},
		"sandbox": {
			"virtuser": "$tmp",
			"paths": {"mode": "base", "bind": [["/mnt", "/home/jane"]], "fsmount": [["/tmp", "tmpfs"]]},
			"gui": "expose"
		},
		"run": {"command": "ls | wc -l", "quiet": true}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(created.Config(), parsed.Config()) {
		t.Errorf("the profile from code differs from the one in JSON format:\n%+v\n%+v", created.Config(), parsed.Config())
	}

	profile, err := pallium.NewProfile(pallium.Config{Network: pallium.Network{Chain: []pallium.Hop{&pallium.SSH{}}}})
	const want = `invalid profile: network.chain[0]: the property "destination" is required`
	if profile != nil || err == nil || err.Error() != want {
		t.Errorf("got (%v, %v), want the error %s", profile, err, want)
	}
}

func ExampleNewProfile() {
	profile, err := pallium.NewProfile(pallium.Config{
		Network: pallium.Network{Chain: []pallium.Hop{
			&pallium.SOCKS{Address: netip.MustParseAddrPort("192.0.2.1:1080")},
			&pallium.Tor{},
		}},
		Run: pallium.Run{Command: []string{"curl", "https://example.com"}},
	})
	if err != nil {
		log.Fatal(err)
	}
	for _, hop := range profile.Config().Network.Chain {
		fmt.Println(hop.Type())
	}
	// Output:
	// socks
	// tor
}

func ExampleParseProfile() {
	_, err := pallium.ParseProfile([]byte(`{
		"chain": [{"type": "tor", "timeout": "60"}],
		"run": {"command": 5}
	}`))
	fmt.Println(err)
	// Output:
	// invalid profile:
	//   chain[0].timeout: must be a number of seconds, not a string
	//   run.command: must be a string or an array of strings, not a number
}
