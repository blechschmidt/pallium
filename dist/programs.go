package dist

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/blechschmidt/pallium/extra/licensing"
	"github.com/blechschmidt/pallium/internal/bundle"
)

// content says what a release contains of an archive.
type content struct {
	// program is the name of the archive in the table of downloads.
	program string
	// files maps names in the archive to names in the bundle.
	files map[string]string
	// licenses maps names in the archive to those of the package licensing. The texts must be the same.
	licenses map[string]string
}

var contents = []content{
	{
		program: tor,
		files: map[string]string{
			"tor/tor":               "tor/tor",
			"tor/libcrypto.so.3":    "tor/lib/libcrypto.so.3",
			"tor/libevent-2.1.so.7": "tor/lib/libevent-2.1.so.7",
			"tor/libssl.so.3":       "tor/lib/libssl.so.3",
			// These files say in which country an address is, for options such as "ExitNodes {de}".
			"data/geoip":  "tor/geoip",
			"data/geoip6": "tor/geoip6",
		},
		licenses: map[string]string{"docs/tor.txt": "tor.txt", "docs/openssl.txt": "openssl.txt", "docs/libevent.txt": "libevent.txt"},
	},
	{
		// The other programs in the directory gvisor-bin are for features that pallium does not use: checkpoints, metrics, and
		// networks outside of the process.
		program: gvisor,
		files: map[string]string{
			"runsc":                              "runsc/runsc",
			"gvisor-bin/gvisor_sentry":           "runsc/gvisor-bin/gvisor_sentry",
			"gvisor-bin/gvisor-sentry-prewarmer": "runsc/gvisor-bin/gvisor-sentry-prewarmer",
			"gvisor-bin/gvisor-proc-umounter":    "runsc/gvisor-bin/gvisor-proc-umounter",
			"gvisor-bin/runsc-fd-parking":        "runsc/gvisor-bin/runsc-fd-parking",
		},
	},
}

// systemLibraries are those that every system with the C library of GNU has, apart from the dynamic linker. Package managers, among
// others, need zlib.
var systemLibraries = []string{"libc.so.6", "libdl.so.2", "libm.so.6", "libpthread.so.0", "libz.so.1"}

// collectPrograms returns the programs of other projects for an architecture, sorted by name.
func collectPrograms(ctx context.Context, arch string, o Options) ([]bundle.File, error) {
	texts := make(map[string]string)
	for _, license := range licensing.All() {
		texts[license.Name] = license.Text
	}
	var files []bundle.File
	for _, c := range contents {
		d, ok := lookup(c.program, arch)
		if !ok {
			return nil, fmt.Errorf("there is no %s for %s", c.program, arch)
		}
		archive, err := d.Fetch(ctx, o.Downloads, o.Logf)
		if err != nil {
			return nil, err
		}
		found, err := c.read(archive, texts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path.Base(d.URL), err)
		}
		files = append(files, found...)
	}
	slices.SortFunc(files, func(a, b bundle.File) int { return strings.Compare(a.Name, b.Name) })
	return files, errors.Join(checkLibraries(files), checkLicenses(files, texts))
}

// read reads the files from the archive. It returns an error if one is missing, or if a license has changed.
func (c content) read(archive string, licenses map[string]string) ([]bundle.File, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader
	if strings.HasSuffix(archive, ".bz2") {
		r = bzip2.NewReader(f)
	} else if r, err = gzip.NewReader(f); err != nil {
		return nil, err
	}
	missing := maps.Clone(c.files)
	maps.Copy(missing, c.licenses)
	var files []bundle.File
	for archive := tar.NewReader(r); len(missing) > 0; {
		header, err := archive.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("there is no file %s", strings.Join(slices.Sorted(maps.Keys(missing)), ", "))
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(header.Name)
		if missing[name] == "" || header.Typeflag != tar.TypeReg {
			continue
		}
		delete(missing, name)
		content, err := io.ReadAll(archive)
		if err != nil {
			return nil, err
		}
		if license, ok := c.licenses[name]; !ok {
			files = append(files, bundle.File{Name: c.files[name], Content: content})
		} else if licenses[license] != string(content) {
			return nil, fmt.Errorf("the license %s has changed, so it has to replace extra/licensing/%s", name, license)
		}
	}
	return files, nil
}

// checkLibraries returns an error if a program needs a library that is neither part of the bundle nor of every system.
func checkLibraries(files []bundle.File) error {
	var errs []error
	for _, file := range files {
		if !bytes.HasPrefix(file.Content, []byte(elf.ELFMAG)) {
			continue // It only contains data.
		}
		program, err := elf.NewFile(bytes.NewReader(file.Content))
		if err != nil {
			return fmt.Errorf("%s: %w", file.Name, err)
		}
		libraries, err := program.ImportedLibraries()
		if err != nil {
			return fmt.Errorf("%s: %w", file.Name, err)
		}
		directory, _, _ := strings.Cut(file.Name, "/")
		for _, library := range libraries {
			isBundled := slices.ContainsFunc(files, func(f bundle.File) bool { return f.Name == directory+"/lib/"+library })
			if !isBundled && !slices.Contains(systemLibraries, library) && !strings.HasPrefix(library, "ld-linux") {
				errs = append(errs, fmt.Errorf("%s needs the library %s", file.Name, library))
			}
		}
	}
	return errors.Join(errs...)
}

// checkLicenses returns an error if a program consists of a Go module whose license is not part of pallium.
func checkLicenses(files []bundle.File, licenses map[string]string) error {
	var errs []error
	for _, file := range files {
		info, err := buildinfo.Read(bytes.NewReader(file.Content))
		if err != nil {
			continue // It is not written in Go.
		}
		for _, module := range info.Deps {
			if name := licensing.OfModule(module.Path); licenses[name] == "" {
				errs = append(errs, fmt.Errorf("%s contains the module %s, but there is no extra/licensing/%s", file.Name, module.Path, name))
			}
		}
	}
	return errors.Join(errs...)
}
