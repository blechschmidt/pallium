package sysutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	// systemDirectories contain programs for the administrator, such as nft. On some systems, they are not in the PATH of
	// other users.
	systemDirectories = []string{"/usr/local/sbin", "/usr/sbin", "/sbin"}
	// ownExecutable returns the path of pallium itself.
	ownExecutable = os.Executable
)

// LookupTool returns the absolute path of an external program that pallium needs. The replacements come from the global
// configuration. They map the names of programs to other names or paths. Programs that have been installed together with
// pallium, see [companions], take precedence over those of the system, because pallium has been tested with them.
//
// If the program does not exist, the error satisfies errors.Is(err, exec.ErrNotFound) or errors.Is(err,
// fs.ErrNotExist).
func LookupTool(name string, replacements map[string]string) (string, error) {
	program, replaced := replacements[name]
	if !replaced {
		program = name
		if directory := companions(); directory != "" && !strings.Contains(name, "/") {
			if path, err := exec.LookPath(filepath.Join(directory, name)); err == nil {
				return path, nil
			}
		}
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

// companions returns the directory with the programs that have been installed together with pallium, or an empty string if there
// is none. If pallium is /usr/bin/pallium, this is /usr/lib/pallium.
//
// Nobody can use this to make pallium start another program. The directories must belong to root or to the owner of pallium,
// who could just as well replace pallium itself, and no other user must be able to change them. Otherwise, this would be
// possible if pallium were in a subdirectory of /tmp, for example.
func companions() string {
	executable, err := ownExecutable()
	if err != nil {
		return ""
	}
	info, err := os.Stat(executable)
	if err != nil {
		return ""
	}
	owner := ownerOf(info)
	directory := filepath.Dir(filepath.Dir(executable))
	for _, next := range []string{"", "lib", "pallium"} {
		directory = filepath.Join(directory, next)
		const byOthers = 0o022
		info, err := os.Stat(directory)
		if err != nil || !info.IsDir() || info.Mode()&byOthers != 0 || ownerOf(info) != 0 && ownerOf(info) != owner {
			return ""
		}
	}
	return directory
}

// ownerOf returns the ID of the user to whom a file belongs.
func ownerOf(info fs.FileInfo) uint32 { return info.Sys().(*syscall.Stat_t).Uid }
