package licensing

import "testing"

func TestOfModule(t *testing.T) {
	for path, want := range map[string]string{
		"gvisor.dev/gvisor":              "gvisor.txt",
		"golang.org/x/crypto":            "go.txt",
		"github.com/google/nftables":     "google-nftables.txt",
		"github.com/moby/sys/capability": "moby-sys-capability.txt",
		"github.com/godbus/dbus/v5":      "godbus-dbus.txt",
		"google.golang.org/protobuf":     "google.golang.org-protobuf.txt",
		"go.yaml.in/yaml/v4":             "go.yaml.in-yaml.txt",
	} {
		if got := OfModule(path); got != want {
			t.Errorf("got %s for %s, want %s", got, path, want)
		}
	}
}
