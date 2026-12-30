package dist

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestPins(t *testing.T) {
	all, err := pins()
	if err != nil {
		t.Fatal(err)
	}
	// Every file contains the name of the architecture, so that a wrong line attracts attention.
	names := map[string]map[string]string{
		tor:       {"amd64": "linux-x86_64-", "arm64": "linux-aarch64-"},
		gvisor:    {"amd64": "/x86_64/", "arm64": "/aarch64/"},
		toolchain: {"arm": "linux-armv6l."},
	}
	versions := make(map[string]string)
	version := regexp.MustCompile(`[0-9]+(\.[0-9]+)+`)
	checksum := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for p, d := range all {
		name := names[p.program][p.arch]
		if p.program == toolchain && name == "" {
			name = "linux-" + p.arch + "."
		}
		if name == "" || !strings.Contains(d.URL, name) || !strings.HasPrefix(d.URL, "https://") || !checksum.MatchString(d.SHA256) {
			t.Errorf("%s for %s: unexpected file %+v", p.program, p.arch, d)
		}
		// All architectures have the same version.
		found := version.FindString(d.URL)
		if first := versions[p.program]; first != "" && first != found {
			t.Errorf("there are the versions %s and %s of %s", first, found, p.program)
		}
		versions[p.program] = found
	}
	for _, target := range targets {
		if _, ok := all[pin{toolchain, target.arch}]; !ok {
			t.Errorf("install.sh cannot install Go on %s", target.arch)
		}
	}

	module, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(module), "\ntoolchain "+Toolchain()+"\n") {
		t.Errorf("go.mod does not contain the toolchain %s", Toolchain())
	}
}

func TestParsePins(t *testing.T) {
	sum := strings.Repeat("0", 64)
	line := "tor amd64 " + sum + " https://example.org/tor.tar.gz\n"
	got, err := parsePins("# comment\n\n" + line)
	if err != nil || len(got) != 1 || got[pin{"tor", "amd64"}] != (Download{URL: "https://example.org/tor.tar.gz", SHA256: sum}) {
		t.Errorf("got %v (%v)", got, err)
	}
	for _, table := range []string{line + line, "tor amd64 " + sum, "tor amd64 1234 https://example.org/tor.tar.gz"} {
		if got, err := parsePins(table); err == nil {
			t.Errorf("got %v for %q, want an error", got, table)
		}
	}
}

// TestFiles checks the names of the files, because users and install.sh depend on them.
func TestFiles(t *testing.T) {
	want := []string{
		"pallium-x86_64-linux", "pallium-x86_64-bundle-linux", "pallium-aarch64-linux", "pallium-aarch64-bundle-linux",
		"pallium-armv7l-linux", "pallium-i386-linux", "pallium-ppc64le-linux", "pallium-riscv64-linux", "pallium-s390x-linux",
	}
	if got := Files(); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := Bundle("amd64"); got != "pallium-x86_64-bundle-linux" {
		t.Errorf("got the bundle %q", got)
	}
	if err := Build(t.Context(), Options{Output: t.TempDir(), Names: []string{"pallium-mips-linux"}, Logf: t.Logf}); err == nil {
		t.Error("there is no error for an unknown name")
	}
}

func TestDownloadName(t *testing.T) {
	for _, d := range append(HelperDownloads("amd64"), GVisor("arm64")) {
		if name := d.Name(); !strings.HasPrefix(name, d.SHA256[:12]+"-") || !strings.HasSuffix(name, path.Base(d.URL)) {
			t.Errorf("got the name %s for %+v", name, d)
		}
	}
}
