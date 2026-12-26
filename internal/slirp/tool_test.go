package slirp

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

func TestSelectBackend(t *testing.T) {
	directory := t.TempDir()
	install := func(name string) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("PATH", directory)
	replacement := install("replacement")
	const missing = "is needed, but it is not installed"

	for _, test := range []struct {
		name      string
		installed []string
		backend   config.SlirpBackend
		programs  map[string]string
		want      string // the name and the path of the program
		errors    []string
	}{
		{name: "embedded", backend: config.SlirpEmbedded},
		{name: "both", installed: []string{"slirpnetstack", "slirp4netns"}, backend: config.SlirpExternal, want: "slirpnetstack slirpnetstack"},
		{name: "only the second one", installed: []string{"slirp4netns"}, backend: config.SlirpExternal, want: "slirp4netns slirp4netns"},
		{name: "none", backend: config.SlirpExternal, errors: []string{`"slirpnetstack" ` + missing, `"slirp4netns" ` + missing}},
		{name: "explicit", installed: []string{"slirpnetstack", "slirp4netns"}, backend: config.Slirp4netns, want: "slirp4netns slirp4netns"},
		{name: "explicit first", installed: []string{"slirpnetstack", "slirp4netns"}, backend: config.SlirpNetstack, want: "slirpnetstack slirpnetstack"},
		{name: "missing", installed: []string{"slirp4netns"}, backend: config.SlirpNetstack, errors: []string{`"slirpnetstack" ` + missing}},
		{
			name: "replaced", backend: config.SlirpExternal, programs: map[string]string{"slirpnetstack": replacement},
			want: "slirpnetstack replacement",
		},
		{
			name: "replacement missing", installed: []string{"slirp4netns"}, backend: config.SlirpExternal,
			programs: map[string]string{"slirpnetstack": "/nonexistent/program"}, want: "slirp4netns slirp4netns",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, name := range test.installed {
				defer os.Remove(install(name))
			}
			tool, path, err := selectTool(test.backend, test.programs)
			got := ""
			if tool != nil {
				got = tool.name + " " + strings.TrimPrefix(path, directory+"/")
			}
			if got != test.want {
				t.Errorf("got the program %q, want %q", got, test.want)
			}
			if (err != nil) != (test.errors != nil) {
				t.Errorf("got the error %v", err)
			}
			for _, want := range test.errors {
				if err != nil && !strings.Contains(err.Error(), want) {
					t.Errorf("got the error %q, want %q", err, want)
				}
			}
		})
	}
}

func TestArguments(t *testing.T) {
	const namespace = "/proc/7/ns/net"
	none, server4, server6 := netip.Addr{}, netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("::1")
	const (
		slirpnetstack = "-quiet -interface tap0 -netns /proc/7/ns/net -ready-file /proc/self/fd/3 " +
			"-deny tcp://0.0.0.0/8:0-65535 -deny tcp://127.0.0.0/8:0-65535 -deny tcp://224.0.0.0/4:0-65535 " +
			"-deny tcp://255.255.255.255/32:0-65535 -deny tcp://[::]/96:0-65535 -deny tcp://[fe80::]/10:0-65535 " +
			"-deny tcp://[ff00::]/8:0-65535 -allow tcp://0.0.0.0/0:0-65535 -allow tcp://[::]/0:0-65535"
		slirp4netns = "--disable-host-loopback --enable-ipv6 --mtu=65520 --ready-fd=3 --netns-type=path "
	)
	for _, test := range []struct {
		arguments func(string, netip.Addr) []string
		server    netip.Addr
		want      string
	}{
		{slirpnetstackArguments, none, slirpnetstack + strings.ReplaceAll(after(slirpnetstack, "/fd/3"), "tcp:", "udp:")},
		{
			slirpnetstackArguments, server4, slirpnetstack + " -R tcp://10.0.2.3:53:127.0.0.53:53" +
				strings.ReplaceAll(after(slirpnetstack, "/fd/3"), "tcp:", "udp:") + " -R udp://10.0.2.3:53:127.0.0.53:53",
		},
		{
			slirpnetstackArguments, server6, slirpnetstack + " -R tcp://[fd00::3]:53:[::1]:53" +
				strings.ReplaceAll(after(slirpnetstack, "/fd/3"), "tcp:", "udp:") + " -R udp://[fd00::3]:53:[::1]:53",
		},
		{slirp4netnsArguments, none, slirp4netns + "--disable-dns " + namespace + " tap0"},
		{slirp4netnsArguments, server4, slirp4netns + namespace + " tap0"},
	} {
		if got := test.arguments(namespace, test.server); strings.Join(got, " ") != test.want || slices.Contains(got, "") {
			t.Errorf("got the arguments\n%q\ninstead of\n%s", got, test.want)
		}
	}
}

// after returns the rest of a text behind a part of it.
func after(text, part string) string {
	_, rest, _ := strings.Cut(text, part)
	return rest
}

func TestFilter(t *testing.T) {
	text := func(server netip.Addr) string {
		filter := filter(server)
		if filter.KillSwitch != "" || len(filter.Restricted) > 0 {
			t.Errorf("there is a kill switch for %s", filter.KillSwitch)
		}
		return nft.Table{Name: "test", Chains: []nft.Chain{{Name: "forward", Hook: nft.Forward, Rules: filter.Exceptions}}}.String()
	}
	const drops = `		iifname "next" ip daddr 0.0.0.0/8 drop
		iifname "next" ip daddr 127.0.0.0/8 drop
		iifname "next" ip daddr 224.0.0.0/4 drop
		iifname "next" ip daddr 255.255.255.255 drop
		iifname "next" ip6 daddr ::/96 drop
		iifname "next" ip6 daddr ::ffff:0.0.0.0/96 drop
		iifname "next" ip6 daddr fe80::/10 drop
		iifname "next" ip6 daddr ff00::/8 drop
		iifname "next" ip daddr 10.0.2.0/24 drop
		iifname "next" ip6 daddr fd00::/64 drop
`
	for server, want := range map[netip.Addr]string{
		{}:                              drops,
		netip.MustParseAddr("10.0.2.3"): "\t\tip daddr 10.0.2.3 udp dport 53 accept\n\t\tip daddr 10.0.2.3 tcp dport 53 accept\n" + drops,
		netip.MustParseAddr("fd00::3"):  "\t\tip6 daddr fd00::3 udp dport 53 accept\n\t\tip6 daddr fd00::3 tcp dport 53 accept\n" + drops,
	} {
		if got := text(server); !strings.HasSuffix(got, "policy accept;\n"+want+"\t}\n}") {
			t.Errorf("%v: got the rules\n%s\ninstead of\n%s", server, got, want)
		}
	}
}

func TestIsReachable(t *testing.T) {
	for server, want := range map[string]bool{
		"192.0.2.1": true, "10.0.3.3": true, "2001:db8::1": true, "fd00:1::3": true, // servers of the network
		"127.0.0.1": false, "127.0.0.53": false, "::1": false, "0.0.0.0": false, // on the host itself
		"10.0.2.3": false, "10.0.2.100": false, "fd00::3": false, // in the networks of the programs
	} {
		if got := isReachable(netip.MustParseAddr(server)); got != want {
			t.Errorf("%s: got %v", server, got)
		}
	}
}

func TestStartTool(t *testing.T) {
	start := func(t *testing.T, ctx context.Context, script string) (*process, *sysutil.Cleanup, error) {
		t.Helper()
		cleanup := &sysutil.Cleanup{}
		t.Cleanup(func() { cleanup.Run() })
		p, err := startTool(ctx, &tool{name: "test"}, exec.Command("/bin/sh", "-c", script), cleanup)
		return p, cleanup, err
	}

	t.Run("ready", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ready")
		p, cleanup, err := start(t, t.Context(), "echo output; sleep 0.2; touch "+path+"; printf x >&3; exec sleep 1000")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Error("the program has not been ready:", err)
		}
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
		if err := p.Wait(); err == nil || err.Error() != "test has ended: signal: terminated\noutput" {
			t.Errorf("got the error %v", err)
		}
	})

	for name, test := range map[string]struct{ script, want string }{
		"failure":       {"echo reason >&2; echo output; exit 3", "test has ended: exit status 3\nreason\noutput"},
		"no output":     {"exit 4", "test has ended: exit status 4"},
		"early success": {"echo output; exit 0", "test has ended without an error\noutput"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := start(t, t.Context(), test.script); err == nil || err.Error() != test.want {
				t.Errorf("got the error %v, want %q", err, test.want)
			}
		})
	}

	// The time limit applies to a program that has no intention of telling that it is ready as well.
	for name, script := range map[string]string{"cancelled": "exec sleep 1000", "cancelled without the file": "exec 3>&-; exec sleep 1000"} {
		t.Run(name, func(t *testing.T) {
			reason := errors.New("the reason")
			ctx, cancel := context.WithCancelCause(t.Context())
			time.AfterFunc(200*time.Millisecond, func() { cancel(reason) })
			begin := time.Now()
			_, cleanup, err := start(t, ctx, script)
			if err != reason {
				t.Errorf("got the error %v, want %v", err, reason)
			}
			if err := cleanup.Run(); err != nil {
				t.Error(err)
			}
			if duration := time.Since(begin); duration > 10*time.Second {
				t.Errorf("this has taken %v", duration)
			}
		})
	}
}
