package session

import (
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/ipc"
)

func TestBundledPrograms(t *testing.T) {
	for name, test := range map[string]struct {
		chain  []hops.Hop
		gvisor bool
		want   []string
	}{
		"nothing":     {chain: []hops.Hop{&hops.SSH{}, &hops.OpenVPN{}, &hops.Dummy{}}},
		"tor":         {chain: []hops.Hop{&hops.SSH{}, &hops.Tor{}, &hops.Tor{}}, want: []string{"tor"}},
		"tor_path":    {chain: []hops.Hop{&hops.Tor{Program: "/usr/bin/tor"}}},
		"another_tor": {chain: []hops.Hop{&hops.Tor{Program: "/usr/bin/tor"}, &hops.Tor{Program: "tor"}}, want: []string{"tor"}},
		"gvisor":      {chain: []hops.Hop{&hops.Tor{}}, gvisor: true, want: []string{"tor", "runsc"}},
	} {
		t.Run(name, func(t *testing.T) {
			c := config.Config{Sandbox: config.Sandbox{GVisor: test.gvisor}}
			if got := bundledPrograms(c, test.chain); !slices.Equal(got, test.want) {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

// TestUseBundle checks that nothing changes for an executable that has been built without any programs.
func TestUseBundle(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	dirs, err := config.FindDirs()
	if err != nil {
		t.Fatal(err)
	}
	p := plan{Programs: map[string]ipc.Bytes{"ssh": "/opt/ssh"}}
	programs, err := p.useBundle(t.Context(), dirs, []hops.Hop{&hops.Tor{}})
	if err != nil || len(programs) > 0 || p.TorDirectory != "" {
		t.Errorf("got the programs %v (%v) and the directory %q", programs, err, p.TorDirectory)
	}
	if got := p.programs(); !maps.Equal(got, map[string]string{"ssh": "/opt/ssh"}) {
		t.Errorf("got the programs %q", got)
	}
	if entries, _ := filepath.Glob(cache + "/*"); entries != nil {
		t.Errorf("got the files %q", entries)
	}
}
