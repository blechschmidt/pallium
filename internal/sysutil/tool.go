package sysutil

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// systemDirectories contain programs for the administrator, such as nft. On some systems, they are not in the PATH of
// other users.
var systemDirectories = []string{"/usr/local/sbin", "/usr/sbin", "/sbin"}

// LookupTool returns the absolute path of an external program that pallium needs. The replacements come from the global
// configuration. They map the names of programs to other names or paths.
//
// If the program does not exist, the error satisfies errors.Is(err, exec.ErrNotFound) or errors.Is(err,
// fs.ErrNotExist).
func LookupTool(name string, replacements map[string]string) (string, error) {
	program, replaced := replacements[name]
	if !replaced {
		program = name
	}
	path, err := exec.LookPath(program)
	if errors.Is(err, exec.ErrNotFound) && !strings.Contains(program, "/") {
		for _, directory := range systemDirectories {
			if path, err := exec.LookPath(filepath.Join(directory, program)); err == nil {
				return path, nil
			}
		}
	}
	switch {
	case err == nil:
		return filepath.Abs(path) // The program can have another working directory.
	case replaced:
		return "", fmt.Errorf("cannot find %s, which the global configuration sets as the path of the program %q: %w",
			program, name, errors.Unwrap(err))
	default:
		return "", fmt.Errorf("the program %q is needed, but it is not installed: %w", name, errors.Unwrap(err))
	}
}
