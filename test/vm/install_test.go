package vm

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestInstallQEMU checks that the harness keeps its QEMU as long as it does not have a better one.
func TestInstallQEMU(t *testing.T) {
	for name, test := range map[string]struct {
		script      string
		interrupted bool
		want        error
	}{
		"works":       {"echo QEMU emulator version 1.0", false, nil},
		"interrupted": {"echo QEMU emulator version 1.0", true, context.Canceled},
		"broken":      {"exit 1", false, errNoQEMU},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t)
			t.Setenv("PATH", t.TempDir()) // Without apt-get, it is not possible to install another one.
			program := privateQEMU(h.path("qemu", "root")).system
			if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(program, []byte("#!/bin/sh\n"+test.script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.interrupted {
				cancel()
			}
			if q, err := h.installQEMU(ctx); !errors.Is(err, test.want) || (q != nil) != (test.want == nil) {
				t.Errorf("got %+v and the error %v, want the error %v", q, err, test.want)
			}
			if _, err := os.Stat(program); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestExtractTar(t *testing.T) {
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	for _, h := range []tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./usr/bin/", Typeflag: tar.TypeDir, Mode: 0o555},
		{Name: "./usr/bin/program", Typeflag: tar.TypeReg, Mode: 0o4755, Size: 4},
		{Name: "./usr/bin/hardlink", Typeflag: tar.TypeLink, Linkname: "./usr/bin/program"},
		{Name: "./usr/bin/symlink", Typeflag: tar.TypeSymlink, Linkname: "program"},
		{Name: "./dev/null", Typeflag: tar.TypeChar},
	} {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			w.Write([]byte("test"))
		}
	}
	w.Close()

	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// Extracting twice replaces the files.
	for range 2 {
		if err := extractTar(root, bytes.NewReader(archive.Bytes()), true); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"program", "hardlink", "symlink"} {
		if got, err := os.ReadFile(filepath.Join(dir, "usr/bin", name)); err != nil || string(got) != "test" {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
	info, err := os.Stat(filepath.Join(dir, "usr/bin/program"))
	if err != nil {
		t.Fatal(err)
	}
	// The other permissions depend on the umask.
	if info.Mode()&os.ModeSetuid != 0 || info.Mode()&0o700 != 0o700 {
		t.Errorf("mode = %v, want an executable file without the set-user-ID bit", info.Mode())
	}
}

// TestExtractResults checks that links from the guest do not lead to files of the host.
func TestExtractResults(t *testing.T) {
	parent := t.TempDir()
	dir, outside := filepath.Join(parent, "results"), filepath.Join(parent, "outside")
	if err := os.WriteFile(outside, []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	for _, h := range []tar.Header{
		{Name: "./output.log", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "./result.json", Typeflag: tar.TypeSymlink, Linkname: outside},
		{Name: "./artifacts/relative", Typeflag: tar.TypeSymlink, Linkname: "../../outside"},
		{Name: "./artifacts/hardlink", Typeflag: tar.TypeLink, Linkname: "./output.log"},
		{Name: "./artifacts/capture.pcap", Typeflag: tar.TypeReg, Mode: 0o644},
	} {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	if err := extractResults(&archive, dir); err != nil {
		t.Fatal(err)
	}
	var names []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			names = append(names, strings.TrimPrefix(path, dir+"/"))
		}
		return err
	})
	if want := []string{"artifacts/capture.pcap", "output.log"}; err != nil || !slices.Equal(names, want) {
		t.Errorf("the files are %q (%v), want %q", names, err, want)
	}
	// This is what the harness does afterwards.
	if err := os.WriteFile(filepath.Join(dir, "result.json"), []byte("result"), 0o600); err != nil {
		t.Error(err)
	}
	if content, err := os.ReadFile(outside); err != nil || string(content) != "host" {
		t.Errorf("the file outside contains %q (%v)", content, err)
	}
}

// An archive must not be able to write files elsewhere.
func TestExtractTarOutside(t *testing.T) {
	outside := t.TempDir()
	for name, headers := range map[string][]tar.Header{
		"parent directory": {{Name: "../escaped", Typeflag: tar.TypeReg, Mode: 0o644}},
		"symbolic link": {
			{Name: "link", Typeflag: tar.TypeSymlink, Linkname: outside},
			{Name: "link/escaped", Typeflag: tar.TypeReg, Mode: 0o644},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var archive bytes.Buffer
			w := tar.NewWriter(&archive)
			for _, h := range headers {
				if err := w.WriteHeader(&h); err != nil {
					t.Fatal(err)
				}
			}
			w.Close()
			parent := t.TempDir()
			dir := filepath.Join(parent, "root")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			if err := extractTar(root, &archive, true); err == nil {
				t.Error("no error")
			}
			for _, path := range []string{filepath.Join(parent, "escaped"), filepath.Join(outside, "escaped")} {
				if _, err := os.Lstat(path); err == nil {
					t.Errorf("%s was created", path)
				}
			}
		})
	}
}
