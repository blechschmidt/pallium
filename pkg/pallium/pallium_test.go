package pallium_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/session"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/pkg/pallium"
)

func TestLoadProfile(t *testing.T) {
	const document, yamlDocument = `{"chain": [{"type": "tor", "user": "debian-tor"}]}`, "chain:\n  - type: tor # Comment\n    user: debian-tor\n"
	want := &pallium.Tor{User: "debian-tor", Timeout: 5 * time.Minute, CircuitBuildTimeout: time.Minute}
	directory := t.TempDir()
	path, yamlPath := filepath.Join(directory, "tor.json"), filepath.Join(directory, "tor.yml")
	for path, document := range map[string]string{path: document, yamlPath: yamlDocument} {
		if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, test := range map[string]struct {
		load func() (*pallium.Profile, error)
		path string
	}{
		"file":          {func() (*pallium.Profile, error) { return pallium.LoadProfile(path) }, path},
		"YAML file":     {func() (*pallium.Profile, error) { return pallium.LoadProfile(yamlPath) }, yamlPath},
		"document":      {func() (*pallium.Profile, error) { return pallium.ParseProfile([]byte(document)) }, ""},
		"YAML document": {func() (*pallium.Profile, error) { return pallium.ParseProfile([]byte(yamlDocument)) }, ""},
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
		})
	}
	t.Run("errors", func(t *testing.T) {
		if profile, err := pallium.LoadProfile(path + ".missing"); profile != nil || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("got (%v, %v) for a missing file", profile, err)
		}
		profile, err := pallium.ParseProfile([]byte(`{"run": {"cmd": "ls"}}`))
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

func TestListProfiles(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root has other directories, which the test would have to change")
	}
	home, runtimeDir := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	expect := func(t *testing.T, want ...pallium.NamedProfile) {
		t.Helper()
		if got, err := pallium.ListProfiles(t.Context()); err != nil || len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Errorf("got the profiles %+v (%v), want %+v", got, err, want)
		}
	}
	expect(t)

	directory := filepath.Join(home, ".config/pallium/profiles")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"tor.json": `{"chain": [{"type": "tor"}]}`, "broken.json": "{", "notes.txt": "{}"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	broken := pallium.NamedProfile{Name: "broken", Path: filepath.Join(directory, "broken.json")}
	tor := pallium.NamedProfile{Name: "tor", Path: filepath.Join(directory, "tor.json")}
	expect(t, broken, tor)

	t.Run("running", func(t *testing.T) {
		// The supervisor of a session has locked this file.
		sessions := session.NewProfileDir(filepath.Join(runtimeDir, "pallium"), "file://"+tor.Path)
		for _, index := range []int{2, 0} {
			path := filepath.Join(string(sessions.Session(index)), "lock")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			lock, err := sysutil.OpenLocked(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
		}
		tor.Sessions = []int{0, 2}
		expect(t, broken, tor)
		profile, err := pallium.LoadProfile(tor.Path)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := profile.Sessions(t.Context()); err != nil || !reflect.DeepEqual(got, tor.Sessions) {
			t.Errorf("got the sessions %v (%v)", got, err)
		}
		if _, err := profile.Session(t.Context(), 1); !errors.Is(err, pallium.ErrNotFound) {
			t.Errorf("got the error %v for a session that does not exist", err)
		}

		// The new file takes precedence, but the sessions still belong to the profile.
		tor.Path = filepath.Join(directory, "tor.yaml")
		if err := os.WriteFile(tor.Path, []byte("chain: [{type: tor}]"), 0o600); err != nil {
			t.Fatal(err)
		}
		expect(t, broken, tor)
		if profile, err = pallium.LoadProfile(tor.Path); err != nil {
			t.Fatal(err)
		}
		if got, err := profile.Sessions(t.Context()); err != nil || !reflect.DeepEqual(got, tor.Sessions) {
			t.Errorf("got the sessions %v (%v) for the new file", got, err)
		}
	})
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

// The program starts a session, in which curl uses the Tor network.
func ExampleProfile_Start() {
	pallium.Init() // has to be the first call in the main function

	ctx := context.Background()
	profile, err := pallium.ParseProfile([]byte(`{"chain": [{"type": "tor"}]}`))
	if err != nil {
		log.Fatal(err)
	}
	session, err := profile.Start(ctx, pallium.SessionOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer session.Stop()
	output, err := session.Command(ctx, "curl", "https://check.torproject.org/api/ip").Output()
	if err != nil {
		log.Print(err)
		return
	}
	fmt.Printf("%s\n", output)
}
