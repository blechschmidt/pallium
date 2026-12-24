package sysutil

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCapabilityNames(t *testing.T) {
	if len(capabilityNames) != unix.CAP_LAST_CAP+1 {
		t.Errorf("got %d names, want %d", len(capabilityNames), unix.CAP_LAST_CAP+1)
	}
	if index := slices.Index(capabilityNames[:], ""); index >= 0 {
		t.Errorf("capability %d has no name", index)
	}
	for _, test := range []struct {
		mask uint64
		want []string
	}{
		{0, nil},
		{1<<unix.CAP_CHOWN | 1<<unix.CAP_NET_ADMIN, []string{"CAP_CHOWN", "CAP_NET_ADMIN"}},
		{1<<unix.CAP_CHECKPOINT_RESTORE | 1<<63, []string{"CAP_CHECKPOINT_RESTORE"}},
		{1<<(unix.CAP_LAST_CAP+1) - 1, capabilityNames[:]},
	} {
		if got := namesOfCapabilities(test.mask); !slices.Equal(got, test.want) {
			t.Errorf("%x: got %q, want %q", test.mask, got, test.want)
		}
	}
}

func TestEffectiveCapabilities(t *testing.T) {
	status, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		t.Fatal(err)
	}
	_, line, _ := strings.Cut(string(status), "\nCapEff:")
	var mask uint64
	if _, err := fmt.Sscanf(line, "%x", &mask); err != nil {
		t.Fatal(err)
	}
	got, err := EffectiveCapabilities()
	if err != nil {
		t.Fatal(err)
	}
	if want := namesOfCapabilities(mask); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
