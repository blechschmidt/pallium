package dist

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/bundle"
)

// writeArchive writes an archive like those of other projects.
func writeArchive(t *testing.T, files map[string]string) string {
	t.Helper()
	var b bytes.Buffer
	compressed := gzip.NewWriter(&b)
	archive := tar.NewWriter(compressed)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := archive.WriteHeader(&tar.Header{Name: "./" + name, Mode: 0o755, Size: int64(len(files[name]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "archive.tar.gz")
	if err := errors.Join(archive.Close(), compressed.Close(), os.WriteFile(path, b.Bytes(), 0o600)); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadArchive(t *testing.T) {
	c := content{files: map[string]string{"a/tor": "tor/tor", "a/lib.so": "tor/lib/lib.so"}, licenses: map[string]string{"docs/tor": "tor.txt"}}
	complete := map[string]string{"a/tor": "program", "a/lib.so": "library", "docs/tor": "license", "data/geoip": "addresses"}
	licenses := map[string]string{"tor.txt": "license"}
	files, err := c.read(writeArchive(t, complete), licenses)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, file := range files {
		got[file.Name] = string(file.Content)
	}
	if want := map[string]string{"tor/tor": "program", "tor/lib/lib.so": "library"}; !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for name, test := range map[string]struct {
		change  func(files map[string]string)
		wantErr string
	}{
		"missing file":    {func(files map[string]string) { delete(files, "a/lib.so") }, "there is no file a/lib.so"},
		"missing license": {func(files map[string]string) { delete(files, "docs/tor") }, "there is no file docs/tor"},
		"changed license": {
			func(files map[string]string) { files["docs/tor"] = "other license" },
			"the license docs/tor has changed, so it has to replace extra/licensing/tor.txt",
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := maps.Clone(complete)
			test.change(changed)
			if _, err := c.read(writeArchive(t, changed), licenses); err == nil || err.Error() != test.wantErr {
				t.Errorf("got the error %v, want %s", err, test.wantErr)
			}
		})
	}
}

// TestCheckPrograms uses this test itself, which is a static program that consists of Go modules.
func TestCheckPrograms(t *testing.T) {
	// The program of this test needs libraries if there is a C compiler.
	path := filepath.Join(t.TempDir(), "program")
	cmd := exec.Command("go", "build", "-o", path, "./cmd/build")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	files := []bundle.File{{Name: "test/test", Content: content}}
	if err := checkLibraries(files); err != nil {
		t.Error(err)
	}
	if err := checkLicenses(files, map[string]string{"go.txt": "license"}); err != nil {
		t.Error(err)
	}
	err = checkLicenses(files, nil)
	if want := "test/test contains the module golang.org/x/sys, but there is no extra/licensing/go.txt"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("got the error %v, want %s", err, want)
	}

	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	files = []bundle.File{{Name: "sh/sh", Content: shell}}
	defer func(original []string) { systemLibraries = original }(systemLibraries)
	systemLibraries = nil
	err = checkLibraries(files)
	if err == nil {
		t.Skip("/bin/sh does not need any libraries on this system")
	}
	if want := "sh/sh needs the library libc"; !strings.Contains(err.Error(), want) {
		t.Errorf("got the error %v, want %s", err, want)
	}
}
