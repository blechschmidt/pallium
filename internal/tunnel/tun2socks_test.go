package tunnel

import (
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/hops"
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
		cmd, err := Config{}.tun2socksCommand(program, "tun0", server)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{program, "--config", "/proc/self/fd/3"}; cmd.Path != program || !slices.Equal(cmd.Args, want) {
			t.Errorf("got the program %s with the arguments %q, want %q", cmd.Path, cmd.Args, want)
		}
		if cmd.SysProcAttr != nil {
			t.Errorf("got the attributes %+v, although the program must run as the user", cmd.SysProcAttr)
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
			cmd, err := Config{}.tun2socksCommand(program, "tun0", server)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(cmd.ExtraFiles[configFD-3])
			if err != nil || string(got) != want {
				t.Errorf("got the configuration %q (%v), want %q", got, err, want)
			}
		}
	})
	t.Run("root", func(t *testing.T) {
		nobody := security.LeastPrivilegedUser()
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
				if want = path; !isAccessible(filepath.Dir(directory)) {
					continue // The directory for temporary files is private.
				}
			}
			cmd, err := Config{Root: true}.tun2socksCommand(path, "tun0", server)
			if err != nil {
				t.Fatal(err)
			}
			if cmd.Path != want || cmd.Args[0] != path {
				t.Errorf("%s: got the program %s with the arguments %q, want %s", name, cmd.Path, cmd.Args, want)
			}
			if user := cmd.SysProcAttr.Credential; int(user.Uid) != nobody.UID || int(user.Gid) != nobody.GID || len(user.Groups) > 0 {
				t.Errorf("%s: got the user %+v, want %+v", name, user, nobody)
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

func TestIsAccessible(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	private := filepath.Join(directory, "private")
	if err := os.WriteFile(private, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(shell, link); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{shell: true, link: true, private: false, "/nonexistent/program": false} {
		if got := isAccessible(path); got != want {
			t.Errorf("%s: got %t, want %t", path, got, want)
		}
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
