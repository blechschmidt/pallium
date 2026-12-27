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
	"sync"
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

// payloadPrograms are the programs that are compiled for the guest, with their packages.
var payloadPrograms = []struct {
	name string
	args []string
}{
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

// buildPayload compiles the programs and collects all files in a new directory. repository is the root directory of the
// module.
func (h *Harness) buildPayload(ctx context.Context, repository, dir string) error {
	h.logf("Compiling the programs")
	var wg sync.WaitGroup
	errs := make([]error, len(payloadPrograms))
	for i, program := range payloadPrograms {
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
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "shard.sh"), shardScript, 0o755); err != nil {
		return err
	}
	// The tests run in this directory, as with "go test".
	if err := os.MkdirAll(filepath.Join(dir, "src/test/integration"), 0o755); err != nil {
		return err
	}
	for _, name := range payloadFiles {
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
			err = copyFile(source, target)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func copyFile(source, target string) error {
	content, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(target, content, 0o644)
}

// installPayload copies the payload into the guest.
func (m *machine) installPayload(ctx context.Context, payload string) error {
	if err := m.upload(ctx, payload, payloadDir); err != nil {
		return err
	}
	return m.run(ctx, "ln -sf "+payloadDir+"/bin/* /usr/local/bin/", nil, nil)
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
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The guest is not trusted, so it must not be able to write outside of the directory.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	r, w := io.Pipe()
	extracted := make(chan error, 1)
	go func() {
		err := extractTar(root, r)
		r.CloseWithError(err)
		extracted <- err
	}()
	err = m.run(ctx, command, nil, w)
	w.CloseWithError(err)
	return errors.Join(err, <-extracted)
}
