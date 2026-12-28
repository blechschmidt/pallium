package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const (
	appName          = "pallium"
	profileExtension = ".json"
)

// Dirs knows the directories in which pallium keeps its files. They depend on the user.
type Dirs struct {
	config  string
	cache   string
	runtime string
	uid     int
}

// FindDirs determines the directories of the current user.
func FindDirs() (Dirs, error) {
	return findDirs(system{
		uid:          os.Getuid(),
		home:         os.Getenv("HOME"),
		cache:        os.Getenv("XDG_CACHE_HOME"),
		runtime:      os.Getenv("XDG_RUNTIME_DIR"),
		runtimeOfAll: "/run/user",
		sharedMemory: "/dev/shm",
		homeOf:       homeOf,
	})
}

// DirsOf returns the directories of another user, as far as they do not depend on the environment of this user.
func DirsOf(uid int) (Dirs, error) { return findDirs(system{uid: uid, homeOf: homeOf}) }

func homeOf(uid int) (string, error) {
	entry, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", err
	}
	return entry.HomeDir, nil
}

// system contains everything that determines the directories of a user.
type system struct {
	uid          int
	home         string // the variable HOME
	cache        string // the variable XDG_CACHE_HOME
	runtime      string // the variable XDG_RUNTIME_DIR
	runtimeOfAll string // contains the runtime directories of the logged-in users, named by user ID
	sharedMemory string // a directory in memory in which all users can create files

	// homeOf returns the home directory of a user according to the password database.
	homeOf func(uid int) (string, error)
}

func findDirs(s system) (Dirs, error) {
	if s.uid == 0 {
		return Dirs{config: "/etc/pallium", cache: "/var/cache/pallium", runtime: "/run/pallium"}, nil
	}
	home := s.home
	if !filepath.IsAbs(home) {
		var err error
		if home, err = s.homeOf(s.uid); err != nil {
			return Dirs{}, fmt.Errorf("cannot determine the home directory, because the variable HOME does not contain an "+
				"absolute path: %w", err)
		}
	}
	cache := s.cache
	if !filepath.IsAbs(cache) {
		cache = filepath.Join(home, ".cache")
	}
	return Dirs{
		config: filepath.Join(home, ".config", appName), cache: filepath.Join(cache, appName), runtime: findRuntime(s), uid: s.uid,
	}, nil
}

// findRuntime determines the runtime directory of a user without root privileges.
func findRuntime(s system) string {
	for _, directory := range []string{s.runtime, filepath.Join(s.runtimeOfAll, strconv.Itoa(s.uid))} {
		if filepath.IsAbs(directory) && checkOwnDirectory(directory, s.uid) == nil {
			return filepath.Join(directory, appName)
		}
	}
	// All users share this directory, so they need different names.
	return filepath.Join(s.sharedMemory, fmt.Sprintf("%s-%d", appName, s.uid))
}

// Config returns the directory with the whole configuration. It does not have to exist.
func (d Dirs) Config() string { return d.config }

// CreateConfig creates the directory with the configuration, unless it exists. In contrast to those of other users, the
// directory of root is open to everybody, because it also contains the global configuration.
func (d Dirs) CreateConfig() error {
	mode := fs.FileMode(0o700)
	if d.uid == 0 {
		mode = 0o755
	}
	err := os.MkdirAll(filepath.Dir(d.config), 0o700)
	if err == nil {
		err = os.Mkdir(d.config, mode)
	}
	if err == nil {
		err = os.Chmod(d.config, mode) // The umask can remove permissions.
	}
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("cannot create the directory for the configuration: %w", err)
	}
	return nil
}

// Profiles returns the directory with the profiles that can be selected by name. It does not have to exist.
func (d Dirs) Profiles() string { return filepath.Join(d.config, "profiles") }

// VirtualUsers returns the directory with the home directories of the virtual users. It does not have to exist.
func (d Dirs) VirtualUsers() string { return filepath.Join(d.config, "virtuser") }

// ProfilePath returns the absolute path of a profile. A text that contains a slash is a path itself. Any other text is
// the name of a file in the profile directory without its extension.
func (d Dirs) ProfilePath(nameOrPath string) (string, error) {
	if nameOrPath == "" {
		return "", errors.New("the name of the profile is empty")
	}
	if !strings.Contains(nameOrPath, "/") {
		return filepath.Join(d.Profiles(), nameOrPath+profileExtension), nil
	}
	path, err := filepath.Abs(nameOrPath)
	if err != nil {
		return "", fmt.Errorf("cannot determine the current directory: %w", err)
	}
	return path, nil
}

// ProfileName is the reverse of ProfilePath: it returns the name of a profile in the profile directory, or the path
// itself for all other files.
func (d Dirs) ProfileName(path string) string {
	name, ok := strings.CutSuffix(filepath.Base(path), profileExtension)
	if ok && name != "" && filepath.Dir(path) == d.Profiles() {
		return name
	}
	return path
}

// ProfileNames returns the sorted names of all files in the profile directory that can be profiles.
func (d Dirs) ProfileNames() ([]string, error) {
	entries, err := os.ReadDir(d.Profiles())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("cannot list the profiles: %w", err)
	}
	var names []string
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), profileExtension)
		if ok && !strings.HasPrefix(entry.Name(), ".") && !entry.IsDir() {
			names = append(names, name)
		}
	}
	slices.Sort(names) // The extension affects the order of the entries.
	return names, nil
}

// Cache returns the directory for files that pallium can create again at any time. It does not have to exist.
func (d Dirs) Cache() string { return d.cache }

// Private returns the directories that no program in a sandbox should be able to access. They do not have to exist.
func (d Dirs) Private() []string { return []string{d.config, d.cache} }

// CreateCache creates the directory for the cache, unless it exists. As with the directory for the configuration, everybody can
// read that of root.
//
// The cache contains programs. Therefore, the method returns an error if another user could have written to the directory.
func (d Dirs) CreateCache() error {
	mode := fs.FileMode(0o700)
	if d.uid == 0 {
		mode = 0o755
	}
	err := os.MkdirAll(filepath.Dir(d.cache), mode)
	if err == nil {
		err = os.Mkdir(d.cache, mode)
	}
	if err == nil {
		err = os.Chmod(d.cache, mode) // The umask can remove permissions.
	}
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("cannot create the directory for the cache: %w", err)
	}
	if err := checkOwnDirectory(d.cache, d.uid); err != nil {
		return fmt.Errorf("cannot use the directory for the cache: %w", err)
	}
	return nil
}

// Runtime returns the directory for the state of running sessions. It creates the directory if it does not exist.
//
// The state determines which processes pallium controls. Therefore, the method returns an error if another user could
// have written to the directory.
func (d Dirs) Runtime() (string, error) {
	mode := fs.FileMode(0o700)
	if d.uid == 0 {
		mode = 0o711 // Hops can run programs as other users, who need access to files in subdirectories.
	}
	if err := os.Mkdir(d.runtime, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("cannot create the runtime directory: %w", err)
	}
	if err := checkOwnDirectory(d.runtime, d.uid); err != nil {
		return "", fmt.Errorf("cannot use the runtime directory: %w", err)
	}
	if err := os.Chmod(d.runtime, mode); err != nil { // The umask can remove permissions.
		return "", fmt.Errorf("cannot change the permissions of the runtime directory: %w", err)
	}
	return d.runtime, nil
}

// checkOwnDirectory returns an error unless the path is a directory to which only the given user can write. It does not
// follow symbolic links, because their target can change.
func checkOwnDirectory(path string, uid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner := info.Sys().(*syscall.Stat_t).Uid
	switch {
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory", path)
	case int64(owner) != int64(uid):
		return fmt.Errorf("%s belongs to the user with the ID %d", path, owner)
	case info.Mode()&0o022 != 0:
		return fmt.Errorf("other users can write to %s", path)
	}
	return nil
}
