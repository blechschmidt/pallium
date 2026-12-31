package sysutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

var (
	// systemDirectories contain programs for the administrator, such as nft. On some systems, they are not in the PATH of
	// other users.
	systemDirectories = []string{"/usr/local/sbin", "/usr/sbin", "/sbin"}
	// ownExecutable returns the path of pallium itself.
	ownExecutable = os.Executable
	// installedBinaries is where install.sh installs pallium. It puts other programs into the directory that belongs to this one, even if
	// pallium itself is elsewhere, for example because the user has only compiled it.
	installedBinaries = "/usr/local/bin"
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
		if !strings.Contains(name, "/") {
			for _, directory := range companions() {
				if path, err := exec.LookPath(filepath.Join(directory, name)); err == nil {
					return path, nil
				}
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

// companions returns the directories with the programs that have been installed together with pallium. If pallium is
// /usr/bin/pallium, the first one is /usr/lib/pallium. The last one is that of install.sh. Those that do not exist are missing.
func companions() []string {
	var directories []string
	if executable, err := ownExecutable(); err == nil {
		if pallium, err := os.Stat(executable); err == nil {
			directories = append(directories, companionsOf(filepath.Dir(executable), status(pallium).Uid))
		}
	}
	// The owner is root, but this can have another number here: In the user namespace of a session, root of the host does not exist.
	if binaries, err := os.Stat(installedBinaries); err == nil {
		directories = append(directories, companionsOf(installedBinaries, status(binaries).Uid))
	}
	return slices.DeleteFunc(directories, func(directory string) bool { return directory == "" })
}

// companionsOf returns the directory with the programs that belong to pallium in the given directory, or an empty string if there
// is none. The owner is that of pallium.
//
// Nobody can use this to make pallium start another program. Only root and those who could just as well replace pallium
// itself may be able to change the directories. Otherwise, this would be possible if pallium were in a subdirectory of
// /tmp, for example.
func companionsOf(directory string, palliumOwner uint32) string {
	binaries, err := os.Stat(directory)
	if err != nil {
		return ""
	}
	const byGroup, byOthers = 0o020, 0o002
	// Debian used to give the group staff write access to all directories in /usr/local.
	groupReplacesPallium := binaries.Mode()&(byGroup|fs.ModeSticky) == byGroup
	directory = filepath.Dir(directory)
	for _, next := range []string{"", "lib", "pallium"} {
		directory = filepath.Join(directory, next)
		info, err := os.Stat(directory)
		if err != nil || !info.IsDir() || info.Mode()&byOthers != 0 {
			return ""
		}
		if owner := status(info).Uid; owner != 0 && owner != palliumOwner {
			return ""
		}
		if info.Mode()&byGroup != 0 && !(groupReplacesPallium && status(info).Gid == status(binaries).Gid) {
			return ""
		}
	}
	return directory
}

// status returns the attributes of a file that only exist on Unix systems.
func status(info fs.FileInfo) *syscall.Stat_t { return info.Sys().(*syscall.Stat_t) }
