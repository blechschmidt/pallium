package vm

import (
	"archive/tar"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"

	"github.com/blechschmidt/pallium/dist"
)

// The payload is copied into the guest before the tests start:
//
//	bin/                      programs, which are also linked in /usr/local/bin
//	shard.sh                  script that runs the tests
//	src/                      files of the repository that the tests use, with the same relative paths

//go:embed guest/shard.sh
var shardScript []byte

// payloadDir is the directory of the payload in the guest.
const payloadDir = guestDir + "/payload"

// payloadProgram is a program that is compiled for the guest.
type payloadProgram struct {
	name string
	args []string // of the go command
}

var payloadPrograms = []payloadProgram{
	{"pallium", []string{"build", "./cmd/pallium"}},
	{"with-reboot-timer", []string{"build", "./test/vm/cmd/with-reboot-timer"}},
	{"lab", []string{"build", "./test/services/cmd/lab"}},
	{"firefox_wrapper", []string{"build", "./extra/tor-browser/firefox_wrapper"}},
	{"example-tor", []string{"build", "./examples/tor"}},
	{"integration.test", []string{"test", "-c", "./test/integration"}},
}

// payloadFiles are the files and directories of the repository that are copied, if they exist. The tests take the profiles
// of the examples from the documentation.
var payloadFiles = []string{"README.md", "doc", "extra", "install.sh", "test/integration/testdata"}

// sourceFiles are what install.sh needs in addition in order to compile pallium.
var sourceFiles = []string{"cmd", "dist/downloads.txt", "go.mod", "go.sum", "internal", "pkg"}

// buildPayload compiles the programs and collects all files in a directory. repository is the root directory of the module.
func (h *Harness) buildPayload(ctx context.Context, repository, dir string) error {
	h.logf("Compiling the programs")
	return errors.Join(buildPrograms(ctx, repository, payloadPrograms, dir), copyPayloadFiles(repository, dir, payloadFiles))
}

// buildReleasePayload is like buildPayload, but pallium is the executable of a release that contains the programs of other projects.
// It is built unless there is a path of an existing one.
func (h *Harness) buildReleasePayload(ctx context.Context, repository, release, dir string) error {
	bin := filepath.Join(dir, "bin")
	if release == "" {
		h.logf("Building the release")
		tmp, err := h.temporaryDir("release")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		name := dist.Bundle("amd64")
		err = dist.Build(ctx, dist.Options{
			Repository: repository, Output: tmp, Downloads: h.path("downloads"), Names: []string{name}, Logf: h.logf,
		})
		if err != nil {
			return err
		}
		release = filepath.Join(tmp, name)
	}
	h.logf("Compiling the tests")
	return errors.Join(
		buildPrograms(ctx, repository, payloadPrograms[len(payloadPrograms)-1:], dir),
		copyFile(release, filepath.Join(bin, "pallium"), 0o755),
		copyPayloadFiles(repository, dir, slices.Concat(payloadFiles, sourceFiles)),
	)
}

// buildPrograms compiles programs for a payload.
func buildPrograms(ctx context.Context, repository string, programs []payloadProgram, dir string) error {
	var wg sync.WaitGroup
	errs := make([]error, len(programs))
	for i, program := range programs {
		wg.Go(func() {
			// Without debug information, the files are about a third smaller. Stack traces still contain line numbers.
			args := append([]string{program.args[0], "-trimpath", "-ldflags=-s -w", "-o", filepath.Join(dir, "bin", program.name)},
				program.args[1:]...)
			cmd := exec.CommandContext(ctx, "go", args...)
			cmd.Dir = repository
			cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
			if out, err := cmd.CombinedOutput(); err != nil {
				errs[i] = fmt.Errorf("compile %s: %w\n%s", program.name, err, out)
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// copyPayloadFiles adds files of the repository, and the script that runs the tests.
func copyPayloadFiles(repository, dir string, names []string) error {
	// The tests run in this directory, as with "go test".
	if err := os.MkdirAll(filepath.Join(dir, "src/test/integration"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "shard.sh"), shardScript, 0o755); err != nil {
		return err
	}
	for _, name := range names {
		source, target := filepath.Join(repository, name), filepath.Join(dir, "src", name)
		info, err := os.Stat(source)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.IsDir() {
			err = os.CopyFS(target, os.DirFS(source))
		} else {
			err = errors.Join(os.MkdirAll(filepath.Dir(target), 0o755), copyFile(source, target, 0o644))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func copyFile(source, target string, mode os.FileMode) error {
	content, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(target, content, mode)
}

// installPayload copies the payload into the guest.
func (m *machine) installPayload(ctx context.Context, payload string) error {
	if err := m.upload(ctx, payload, payloadDir); err != nil {
		return err
	}
	command := "ln -sf"
	if m.image.seed != "" {
		// The rules of AppArmor and SELinux on other systems depend on the directory of the programs.
		command = "cp -f"
	}
	return m.run(ctx, command+" "+payloadDir+"/bin/* /usr/local/bin/", nil, nil)
}

// upload copies a directory into the guest. The files belong to root and can be read by everybody.
func (m *machine) upload(ctx context.Context, dir, target string) error {
	r, w := io.Pipe()
	go func() {
		archive := tar.NewWriter(w)
		w.CloseWithError(errors.Join(addDirectory(archive, dir), archive.Close()))
	}()
	defer r.Close()
	return m.run(ctx, fmt.Sprintf("mkdir -p %[1]s && tar --extract --no-same-owner --directory=%[1]s", quote(target)), r, nil)
}

// addDirectory adds the content of a directory to a tar archive.
func addDirectory(archive *tar.Writer, dir string) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		link := ""
		if info.Mode()&fs.ModeSymlink != 0 {
			if link, err = os.Readlink(path); err != nil {
				return err
			}
		}
		header, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		if header.Name, err = filepath.Rel(dir, path); err != nil {
			return err
		}
		// The umask of the host does not matter in the guest.
		header.Uid, header.Gid, header.Uname, header.Gname = 0, 0, "", ""
		header.Mode = 0o644
		if info.IsDir() || info.Mode()&0o100 != 0 {
			header.Mode = 0o755
		}
		if err := archive.WriteHeader(header); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		_, err = io.Copy(archive, f)
		return errors.Join(err, f.Close())
	})
}

// download extracts the output of a command, which must be a tar archive, into a directory.
func (m *machine) download(ctx context.Context, command, dir string) error {
	r, w := io.Pipe()
	extracted := make(chan error, 1)
	go func() {
		err := extractResults(r, dir)
		r.CloseWithError(err)
		extracted <- err
	}()
	err := m.run(ctx, command, nil, w)
	w.CloseWithError(err)
	return errors.Join(err, <-extracted)
}

// extractResults extracts an archive that the guest has created into a directory. The guest is not trusted, so it must not get
// access to other files of the host.
//
// That is why links are left out. The harness writes files to the same directory afterwards, and could otherwise overwrite
// the file to which a link leads. A workflow that publishes the directory would publish the content of this file.
func extractResults(archive io.Reader, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return extractTar(root, archive, false)
}
