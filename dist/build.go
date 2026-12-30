// Package dist builds the files of a release of pallium.
//
// There is a static executable for each architecture, and one that also contains the programs of other projects that pallium
// needs, see the package bundle. The same commit always results in the same files, whoever builds them, so everybody can verify a
// release. See "Building" in README.md.
package dist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/blechschmidt/pallium/internal/bundle"
)

// Checksums is the name of the file with the SHA-256 checksums of all others, in the format of sha256sum.
const Checksums = "SHA256SUMS"

// parallelBuilds limits how many files are built at the same time. The compiler uses all processors, but the linker and the
// compression of the bundle do not.
const parallelBuilds = 3

// target is an architecture.
type target struct {
	// machine is the name in the names of the files. In most cases, this is the output of "uname -m".
	machine string
	// arch is the name that Go uses.
	arch string
	// level selects the oldest processors on which the executable runs.
	level string
}

var targets = []target{
	{machine: "x86_64", arch: "amd64", level: "GOAMD64=v1"},
	{machine: "aarch64", arch: "arm64", level: "GOARM64=v8.0"},
	{machine: "armv7l", arch: "arm", level: "GOARM=7"},
	{machine: "i386", arch: "386", level: "GO386=sse2"},
	{machine: "ppc64le", arch: "ppc64le", level: "GOPPC64=power8"},
	{machine: "riscv64", arch: "riscv64", level: "GORISCV64=rva20u64"},
	{machine: "s390x", arch: "s390x"},
}

// file is a file of a release.
type file struct {
	target
	bundled bool // with the programs of other projects
}

func (f file) name() string {
	if f.bundled {
		return "pallium-" + f.machine + "-bundle-linux"
	}
	return "pallium-" + f.machine + "-linux"
}

func files() []file {
	var result []file
	for _, t := range targets {
		result = append(result, file{target: t})
		if HelperDownloads(t.arch) != nil {
			result = append(result, file{target: t, bundled: true})
		}
	}
	return result
}

// Files returns the names of all files of a release, except [Checksums].
func Files() []string {
	var names []string
	for _, f := range files() {
		names = append(names, f.name())
	}
	return names
}

// Bundle returns the name of the file for an architecture of Go that contains the programs of other projects.
func Bundle(arch string) string {
	i := slices.IndexFunc(targets, func(t target) bool { return t.arch == arch })
	return file{target: targets[i], bundled: true}.name()
}

// Options configure [Build].
type Options struct {
	// Repository is the root directory of the module.
	Repository string
	// Output receives the files. The directory is created if it does not exist.
	Output string
	// Downloads is the directory for the archives with the programs of other projects, which are downloaded only once.
	Downloads string
	// Names selects some of [Files]. If it is empty, all of them are built.
	Names []string
	// Logf reports the progress.
	Logf func(format string, args ...any)
}

// Build builds the files of a release, and [Checksums] with their checksums.
func Build(ctx context.Context, o Options) error {
	all := files()
	selected := all
	if len(o.Names) > 0 {
		selected = nil
		for _, name := range o.Names {
			i := slices.IndexFunc(all, func(f file) bool { return f.name() == name })
			if i < 0 {
				return fmt.Errorf("there is no file %q in a release, only %s", name, strings.Join(Files(), ", "))
			}
			selected = append(selected, all[i])
		}
	}
	// The compiler runs in another directory.
	for _, directory := range []*string{&o.Repository, &o.Output} {
		var err error
		if *directory, err = filepath.Abs(*directory); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(o.Output, 0o755); err != nil {
		return err
	}
	lines, errs := make([]string, len(selected)), make([]error, len(selected))
	slots := make(chan struct{}, parallelBuilds)
	var wg sync.WaitGroup
	for i, f := range selected {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if errs[i] = f.build(ctx, o); errs[i] != nil {
				errs[i] = fmt.Errorf("%s: %w", f.name(), errs[i])
				return
			}
			var sum string
			sum, errs[i] = checksumOf(filepath.Join(o.Output, f.name()))
			lines[i] = fmt.Sprintf("%s  %s\n", sum, f.name())
			o.Logf("Built %s", f.name())
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(o.Output, Checksums), []byte(strings.Join(lines, "")), 0o644)
}

// build builds a file. The compiler does not see any setting of the user that could change the result.
func (f file) build(ctx context.Context, o Options) error {
	// Without debug information, the file is about a third smaller. Stack traces still contain names and line numbers.
	args := []string{"build", "-trimpath", "-ldflags=-s -w", "-o", filepath.Join(o.Output, f.name())}
	if f.bundled {
		overlay, remove, err := f.writeBundle(ctx, o)
		if err != nil {
			return err
		}
		defer remove()
		args = append(args, "-tags="+bundle.Tag, "-overlay="+overlay)
	}
	cmd := exec.CommandContext(ctx, "go", append(args, "./cmd/pallium")...)
	cmd.Dir = o.Repository
	cmd.Env = append(Environment(), "GOOS=linux", "GOARCH="+f.arch, "CGO_ENABLED=0")
	if f.level != "" {
		cmd.Env = append(cmd.Env, f.level)
	}
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build: %w\n%s", err, output)
	}
	return nil
}

// Environment returns the environment for the go command, which determines the version of the compiler and its default settings. The
// go command downloads this version if it is not installed.
func Environment() []string {
	return append(os.Environ(), "GOTOOLCHAIN="+Toolchain(), "GOENV=off", "GOWORK=off", "GOFLAGS=", "GOEXPERIMENT=", "GODEBUG=", "GOFIPS140=")
}

// writeBundle writes the archive with the programs, and an overlay for the compiler, for which the archive is therefore a part of
// the repository. The caller removes both.
func (f file) writeBundle(ctx context.Context, o Options) (overlay string, remove func(), err error) {
	programs, err := collectPrograms(ctx, f.arch, o)
	if err != nil {
		return "", nil, err
	}
	directory, err := os.MkdirTemp("", "pallium-dist-")
	if err != nil {
		return "", nil, err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(directory)
		}
	}()
	archive, err := os.Create(filepath.Join(directory, bundle.ArchiveName))
	if err != nil {
		return "", nil, err
	}
	if err := errors.Join(bundle.Write(archive, programs), archive.Close()); err != nil {
		return "", nil, err
	}
	content, err := json.Marshal(map[string]map[string]string{
		"Replace": {filepath.Join(o.Repository, "internal/bundle", bundle.ArchiveName): archive.Name()},
	})
	if err != nil {
		return "", nil, err
	}
	overlay = filepath.Join(directory, "overlay.json")
	return overlay, func() { os.RemoveAll(directory) }, os.WriteFile(overlay, content, 0o600)
}

func checksumOf(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
