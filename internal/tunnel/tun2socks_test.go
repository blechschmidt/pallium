package tunnel

import (
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/proxy"
	"github.com/blechschmidt/pallium/internal/security"
)

func TestTun2socksCommand(t *testing.T) {
	address := netip.MustParseAddrPort("192.0.2.1:1080")
	server := proxy.Server{Protocol: proxy.SOCKS5, Address: address, Username: "jane/doe", Password: `se:cr"et`}
	program := filepath.Join(t.TempDir(), "tun2socks")
	if err := os.WriteFile(program, nil, 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("path", func(t *testing.T) {
		cmd, err := tun2socksCommand(program, "tun0", server, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{program, "--config", "/proc/self/fd/3"}; cmd.Path != program || !slices.Equal(cmd.Args, want) {
			t.Errorf("got the program %s with the arguments %q, want %q", cmd.Path, cmd.Args, want)
		}
		if cmd.SysProcAttr != nil || cmd.Env != nil {
			t.Errorf("got the attributes %+v and the environment %q, want those of the current user", cmd.SysProcAttr, cmd.Env)
		}
	})
	t.Run("configuration", func(t *testing.T) {
		for want, server := range map[string]proxy.Server{
			"device: \"tun0\"\nproxy: \"socks5://jane%2Fdoe:se%3Acr%22et@192.0.2.1:1080\"\nloglevel: \"warning\"\n": server,
			"device: \"tun0\"\nproxy: \"socks4://jane@192.0.2.1:1080\"\nloglevel: \"warning\"\n": {
				Protocol: proxy.SOCKS4, Address: address, Username: "jane",
			},
			"device: \"tun0\"\nproxy: \"http://[2001:db8::1]:3128\"\nloglevel: \"warning\"\n": {
				Protocol: proxy.HTTP, Address: netip.MustParseAddrPort("[2001:db8::1]:3128"),
			},
		} {
			cmd, err := tun2socksCommand(program, "tun0", server, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(cmd.ExtraFiles[configFD-3])
			if err != nil || string(got) != want {
				t.Errorf("got the configuration %q (%v), want %q", got, err, want)
			}
		}
	})
	t.Run("user", func(t *testing.T) {
		t.Setenv("ROOT_TOKEN", "secret")
		user := security.User{UID: 61184, GID: 61185}
		for name, test := range map[string]struct {
			mode os.FileMode // of the directory
			want string
		}{"public": {0o755, ""}, "private": {0o700, "/proc/self/fd/4"}} {
			directory := filepath.Join(t.TempDir(), name)
			if err := os.Mkdir(directory, test.mode); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, "tun2socks")
			if err := os.WriteFile(path, nil, 0o755); err != nil {
				t.Fatal(err)
			}
			want := test.want
			if want == "" {
				if want = path; !mayExecute(filepath.Dir(directory), netns.User{UID: user.UID, GID: user.GID}) {
					continue // The directory for temporary files is private.
				}
			}
			cmd, err := tun2socksCommand(path, "tun0", server, &user)
			if err != nil {
				t.Fatal(err)
			}
			if cmd.Path != want || cmd.Args[0] != path {
				t.Errorf("%s: got the program %s with the arguments %q, want %s", name, cmd.Path, cmd.Args, want)
			}
			if got := cmd.SysProcAttr.Credential; got.Uid != 61184 || got.Gid != 61185 || len(got.Groups) > 0 {
				t.Errorf("%s: got the user %+v, want %+v", name, got, user)
			}
			if !slices.Contains(cmd.Env, "PATH="+os.Getenv("PATH")) || strings.Contains(strings.Join(cmd.Env, "\n"), "secret") {
				t.Errorf("%s: got the environment %q", name, cmd.Env)
			}
		}
	})
}

func TestCredentials(t *testing.T) {
	server := proxy.Server{Protocol: proxy.SOCKS5, Address: netip.MustParseAddrPort("192.0.2.1:1080")}
	if got := credentials(server); got != nil {
		t.Errorf("got %q without a username", got)
	}
	server.Username, server.Password = "jane/doe", "se:cret"
	got := credentials(server)
	if len(got) != 1 || !strings.Contains(server.URL(), got[0]) || strings.ReplaceAll(server.URL(), got[0], "") != server.String() {
		t.Errorf("got %q for the URL %s", got, server.URL())
	}
}

func TestProxyServer(t *testing.T) {
	address := netip.MustParseAddrPort("192.0.2.1:1")
	settings := hops.Proxy{Address: address, Username: "jane", Password: "secret"}
	want := proxy.Server{Protocol: proxy.SOCKS5, Address: address, Username: "jane", Password: "secret"}
	if got := socksServer(&hops.SOCKS{Proxy: settings, Version: 5}); got != want {
		t.Errorf("got %+v for version 5", got)
	}
	want.Protocol = proxy.HTTP
	if got := httpServer(&hops.HTTP{Proxy: settings}); got != want {
		t.Errorf("got %+v for HTTP", got)
	}
	want.Protocol, want.Password = proxy.SOCKS4, ""
	settings.Password = ""
	if got := socksServer(&hops.SOCKS{Proxy: settings, Version: 4}); got != want {
		t.Errorf("got %+v for version 4", got)
	}
}
