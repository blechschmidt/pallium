package vm

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// qemuPackages are the packages of Debian and Ubuntu that contain QEMU.
var qemuPackages = []string{"qemu-system-x86", "qemu-utils"}

// errNoQEMU is returned if QEMU is neither installed nor can be downloaded.
var errNoQEMU = errors.New("QEMU is not installed, and it can only be downloaded on Debian and Ubuntu. Install " +
	"qemu-system-x86_64 and qemu-img")

// installQEMU installs QEMU in the cache directory. This does not need root privileges and does not change the system:
// apt downloads the packages into a directory of its own and verifies their signatures as usual.
func (h *Harness) installQEMU(ctx context.Context) (*qemu, error) {
	dir := h.path("qemu")
	q := privateQEMU(filepath.Join(dir, "root"))
	if _, err := q.version(ctx); err == nil {
		return q, nil
	}
	lock, err := h.lock(ctx, dir+".lock", "installing QEMU")
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if _, err := q.version(ctx); err == nil {
		return q, nil // another process has installed it in the meantime
	}
	if err := ctx.Err(); err != nil {
		return nil, err // This is why the program has failed. It can still work.
	}
	for _, program := range []string{"apt-get", "dpkg-deb"} {
		if _, err := exec.LookPath(program); err != nil {
			return nil, errNoQEMU
		}
	}

	if _, err := os.Stat(dir); err == nil {
		h.logf("The QEMU in %s does not work any more. Installing it again.", dir)
	} else {
		h.logf("QEMU is not installed. Downloading it into %s", dir)
	}
	tmp, err := h.temporaryDir("qemu")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	packages, err := downloadPackages(ctx, filepath.Join(tmp, "apt"), qemuPackages)
	if err != nil {
		return nil, fmt.Errorf("download QEMU: %w", err)
	}
	install := filepath.Join(tmp, "qemu")
	if err := extractPackages(ctx, packages, filepath.Join(install, "root")); err != nil {
		return nil, fmt.Errorf("extract QEMU: %w", err)
	}
	version, err := privateQEMU(filepath.Join(install, "root")).version(ctx)
	if err != nil {
		return nil, fmt.Errorf("the downloaded QEMU does not work: %w", err)
	}
	if err := errors.Join(os.RemoveAll(dir), os.Rename(install, dir)); err != nil {
		return nil, err
	}
	h.logf("Installed QEMU %s", version)
	return q, nil
}

// privateQEMU returns the QEMU in a directory into which the packages were extracted.
func privateQEMU(root string) *qemu {
	return &qemu{
		system: filepath.Join(root, "usr/bin/qemu-system-x86_64"),
		img:    filepath.Join(root, "usr/bin/qemu-img"),
		env:    []string{"LD_LIBRARY_PATH=" + filepath.Join(root, "usr/lib/x86_64-linux-gnu")},
		args:   []string{"-L", filepath.Join(root, "usr/share/qemu"), "-L", filepath.Join(root, "usr/share/seabios")},
	}
}

// downloadPackages downloads packages with all of their dependencies and returns the paths of the files.
func downloadPackages(ctx context.Context, dir string, packages []string) ([]string, error) {
	state, cache := filepath.Join(dir, "state"), filepath.Join(dir, "cache")
	for _, d := range []string{filepath.Join(state, "lists/partial"), filepath.Join(cache, "archives/partial")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	// The empty status file makes apt download all dependencies, even if the system has them. QEMU then keeps working
	// when the system is upgraded.
	status := filepath.Join(dir, "status")
	if err := os.WriteFile(status, nil, 0o600); err != nil {
		return nil, err
	}
	options := []string{
		"-q", "-y",
		"-o", "Dir::State=" + state,
		"-o", "Dir::State::status=" + status,
		"-o", "Dir::Cache=" + cache,
		"-o", "APT::Sandbox::User=",
		"-o", "APT::Architecture=amd64",
		"-o", "APT::Architectures=amd64",
		"-o", "Acquire::Languages=none",
		"-o", "Acquire::Retries=3",
		"-o", "Dpkg::Use-Pty=0",
	}
	for _, command := range [][]string{
		{"update"},
		append([]string{"install", "--download-only", "--no-install-recommends"}, packages...),
	} {
		cmd := exec.CommandContext(ctx, "apt-get", append(slices.Clone(options), command...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("apt-get %s: %w\n%s", command[0], err, out)
		}
	}
	return filepath.Glob(filepath.Join(cache, "archives", "*.deb"))
}

// extractPackages extracts Debian packages into a new directory.
//
// "dpkg-deb --extract" runs tar, which uses system calls that a hardened service may not use. dpkg-deb is only used to
// decompress the packages, because the standard library does not support zstd.
func extractPackages(ctx context.Context, packages []string, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// An os.Root rejects paths and symbolic links that lead out of the directory.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, file := range packages {
		// The C library must match the dynamic loader of the system, so QEMU uses the one of the system.
		if strings.HasPrefix(filepath.Base(file), "libc6_") {
			continue
		}
		cmd := exec.CommandContext(ctx, "dpkg-deb", "--fsys-tarfile", file)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		extractErr := extractTar(root, stdout, true)
		if err := errors.Join(extractErr, cmd.Wait()); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(file), err)
		}
	}
	return nil
}

// extractTar extracts the directories and files of a tar archive, and the links if they are permitted. Owners and special
// permissions are ignored.
func extractTar(root *os.Root, r io.Reader, permitLinks bool) error {
	archive := tar.NewReader(r)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			// Read the padding, so that the writing process does not fail.
			_, err := io.Copy(io.Discard, r)
			return err
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(header.Name)
		isLink := header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink
		if name == "." || isLink && !permitLinks {
			continue
		}
		if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		mode := header.FileInfo().Mode().Perm()
		switch header.Typeflag {
		case tar.TypeDir:
			err = root.MkdirAll(name, mode|0o700)
		case tar.TypeReg:
			err = extractFile(root, name, mode|0o600, archive)
		case tar.TypeSymlink:
			err = replace(root, name, func() error { return root.Symlink(header.Linkname, name) })
		case tar.TypeLink:
			err = replace(root, name, func() error { return root.Link(filepath.Clean(header.Linkname), name) })
		}
		if err != nil {
			return fmt.Errorf("%s: %w", header.Name, err)
		}
	}
}

func extractFile(root *os.Root, name string, mode fs.FileMode, r io.Reader) error {
	return replace(root, name, func() error {
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, r)
		return errors.Join(err, f.Close())
	})
}

// replace removes a file, if it exists, before create creates it again.
func replace(root *os.Root, name string, create func() error) error {
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return create()
}

// marshalIndent encodes a value that is known to be valid.
func marshalIndent(v any) []byte {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(data, '\n')
}
