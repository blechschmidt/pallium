package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// globalPath is the path of the global configuration.
const globalPath = "/etc/pallium/global.json"

// globalMode contains the permissions that the global configuration can have.
const globalMode fs.FileMode = 0o644

// Global is the configuration that the administrator of the system makes for all users.
type Global struct {
	// Programs maps the names of external programs, such as tor, to the paths or names that are used instead.
	Programs map[string]string
	// Warnings describes parts of the file that have no effect.
	Warnings []string
}

// LoadGlobal reads the global configuration. If the file does not exist, the result is empty.
func LoadGlobal() (Global, error) {
	return loadGlobal(globalPath, 0)
}

func loadGlobal(path string, owner uint32) (Global, error) {
	document, err := readTrusted(path, owner)
	if errors.Is(err, fs.ErrNotExist) {
		return Global{}, nil
	}
	if err != nil {
		return Global{}, fmt.Errorf("cannot read the global configuration: %w", err)
	}
	global, warnings, err := jsonconf.Decode(document, readGlobal)
	if err != nil {
		return Global{}, fmt.Errorf("invalid global configuration %s: %w", path, err)
	}
	global.Warnings = warnings
	return global, nil
}

// readTrusted reads a file that only its owner can modify.
func readTrusted(path string, owner uint32) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// Checking the open file rather than the path makes sure that it is the one whose content is used.
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Sys().(*syscall.Stat_t).Uid != owner || info.Mode()&^globalMode != 0 {
		return nil, fmt.Errorf("%s must be a file that belongs to root and that only root can write to (chmod %o)",
			path, globalMode)
	}
	return io.ReadAll(file)
}

func readGlobal(v jsonconf.Value) (Global, error) {
	global := Global{Programs: make(map[string]string)}
	err := v.Object(jsonconf.Properties{
		"paths": func(v jsonconf.Value) error {
			members, err := v.Members()
			errs := []error{err}
			for _, member := range members {
				program, err := member.Value.Text()
				if err == nil && (program == "" || strings.Contains(program, "/") && !strings.HasPrefix(program, "/")) {
					err = member.Value.At.Errorf("must be an absolute path or the name of a program")
				}
				errs = append(errs, err)
				global.Programs[member.Name] = program
			}
			return errors.Join(errs...)
		},
	})
	return global, err
}
