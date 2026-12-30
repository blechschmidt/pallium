package vm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// CacheEnv is the environment variable that overrides the location of the cache directory.
const CacheEnv = "PALLIUM_VM_CACHE"

// PatienceEnv is the variable that says how long the harness waits for memory while no virtual machine is running that could release some.
// Other programs may need the memory only for a while. On a system with too little of it, however, waiting does not help.
const PatienceEnv = "PALLIUM_VM_PATIENCE"

const defaultPatience = 10 * time.Minute

// A Harness creates virtual machines. Several of them, also in different processes, can use the same cache directory at
// the same time.
type Harness struct {
	cacheDir string
	logf     func(format string, args ...any)
	patience time.Duration // see PatienceEnv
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
	patience := defaultPatience
	if value := os.Getenv(PatienceEnv); value != "" {
		if patience, err = time.ParseDuration(value); err != nil {
			return nil, fmt.Errorf("invalid value of %s: %w", PatienceEnv, err)
		}
	}
	return &Harness{cacheDir: dir, logf: logf, patience: patience}, nil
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
