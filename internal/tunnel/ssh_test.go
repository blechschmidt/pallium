package tunnel

import (
	"slices"
	"testing"

	"github.com/blechschmidt/pallium/internal/hops"
)

func TestSSHCommand(t *testing.T) {
	common := []string{
		"/usr/bin/ssh", "-N", "-D", "127.0.0.1:1080", "-o", "ClearAllForwardings=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
	}
	t.Run("destination", func(t *testing.T) {
		for _, destination := range []string{
			"alice@ssh.test", "ssh://alice@[2001:db8::1]:2222", "server", "-oProxyCommand=touch file", "a b; c",
		} {
			got := sshCommand("/usr/bin/ssh", &hops.SSH{Destination: destination})
			if want := append(slices.Clone(common), "--", destination); !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		}
	})
	t.Run("args", func(t *testing.T) {
		args := []string{"-p", "2222", "-i", "/home/alice/a key", "-J", "jump.test"}
		got := sshCommand("/usr/bin/ssh", &hops.SSH{Destination: "server", Args: args})
		if want := append(append(slices.Clone(common), args...), "--", "server"); !slices.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	})
}
