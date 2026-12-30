package dist

import (
	_ "embed"
	"fmt"
	"path"
	"strings"
	"sync"
)

// downloads is a table, which install.sh reads as well.
//
//go:embed downloads.txt
var downloads string

// The programs in the table. Toolchain is the version of Go that compiles the releases.
const (
	tor       = "tor"
	gvisor    = "gvisor"
	toolchain = "go"
)

// pin says which file contains a program for an architecture.
type pin struct{ program, arch string }

var pins = sync.OnceValues(func() (map[pin]Download, error) { return parsePins(downloads) })

func parsePins(table string) (map[pin]Download, error) {
	result := make(map[pin]Download)
	for line := range strings.Lines(table) {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(line, "#") {
			continue
		}
		if len(fields) != 4 || len(fields[2]) != 64 {
			return nil, fmt.Errorf("invalid line: %q", line)
		}
		p := pin{program: fields[0], arch: fields[1]}
		if _, exists := result[p]; exists {
			return nil, fmt.Errorf("there are two lines for %s on %s", p.program, p.arch)
		}
		result[p] = Download{SHA256: fields[2], URL: fields[3]}
	}
	return result, nil
}

// lookup returns the file that contains a program for an architecture, and whether there is any.
func lookup(program, arch string) (Download, bool) {
	all, err := pins()
	if err != nil {
		panic(err) // The table is part of the program.
	}
	d, ok := all[pin{program, arch}]
	return d, ok
}

// GVisor returns the archive with the release of gVisor that pallium contains and that is used for all tests.
func GVisor(arch string) Download {
	d, _ := lookup(gvisor, arch)
	return d
}

// HelperDownloads returns the archives with the programs that are part of a release for an architecture.
func HelperDownloads(arch string) []Download {
	var result []Download
	for _, program := range []string{tor, gvisor} {
		if d, ok := lookup(program, arch); ok {
			result = append(result, d)
		}
	}
	return result
}

// Toolchain returns the version of Go that compiles the releases, for example "go1.27.5".
func Toolchain() string {
	d, _ := lookup(toolchain, "amd64")
	version, _, _ := strings.Cut(path.Base(d.URL), ".linux-")
	return version
}
