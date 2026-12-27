package vm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// CacheEnv is the environment variable that overrides the location of the cache directory.
const CacheEnv = "PALLIUM_VM_CACHE"

// A Harness creates virtual machines. Several of them, also in different processes, can use the same cache directory at
// the same time.
type Harness struct {
	cacheDir string
	logf     func(format string, args ...any)
	idle     idleTime
}

// NewHarness returns a Harness that reports its progress with logf.
func NewHarness(logf func(format string, args ...any)) (*Harness, error) {
	dir := os.Getenv(CacheEnv)
	if dir == "" {
		userCache, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("no cache directory, set %s: %w", CacheEnv, err)
		}
		dir = filepath.Join(userCache, "pallium-vm")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Harness{cacheDir: dir, logf: logf}, nil
}

// CacheDir returns the directory for downloads, images and running machines.
func (h *Harness) CacheDir() string { return h.cacheDir }

// path returns a path in the cache directory.
func (h *Harness) path(elements ...string) string {
	return filepath.Join(append([]string{h.cacheDir}, elements...)...)
}

// temporaryPrefix is the beginning of the names of temporary directories in the cache directory.
const temporaryPrefix = "pallium-tmp-"

// temporaryDir creates a directory that the caller must delete. If the process is killed before that, Clean deletes it.
func (h *Harness) temporaryDir(name string) (string, error) {
	return os.MkdirTemp(h.cacheDir, temporaryPrefix+name+"-")
}

// writeFileAtomically replaces a file in one step, so that other processes never see an incomplete file.
func writeFileAtomically(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the file was renamed
	_, err = f.Write(data)
	if err := errors.Join(err, f.Chmod(mode), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
