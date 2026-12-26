package netns

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// etcDirectory gets an overlay in each set of namespaces.
	etcDirectory = "/etc"
	// upperName and workName are the directories in which the kernel stores the changes to an overlay.
	upperName = "upper"
	workName  = "work"
	// stagingDirectory is where a new root directory is prepared. Any existing directory is suitable.
	stagingDirectory = "/tmp"
	// createdMode contains the permissions of the directories and files that serve as the target of a mount.
	createdMode = 0o755
	// systemMountFlags are the flags for file systems in which programs and devices have no place.
	systemMountFlags = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
)

// Mount describes a mount in the mount namespace of a set.
type Mount struct {
	// Source is a file or directory. For file systems like tmpfs, it is only a name that programs see.
	Source string
	// Target is the absolute path at which the source or the file system appears. If it does not exist, it is created.
	//
	// Only the first mount can have the target /. It replaces the whole root directory. The new one contains /proc and the
	// targets of the other mounts.
	Target string
	// Type is the type of the file system, for example tmpfs. If it is empty, the mount is a bind mount, which makes the
	// source, including all mounts below it, appear at a second place.
	Type string
	// Flags are flags of the mount system call, such as unix.MS_NOSUID. They have no effect on bind mounts.
	Flags uintptr
	// Options are the options of the file system. An option without a value has an empty string.
	Options map[string]string
	// SkipMissing says that the mount only covers something. It is not necessary if the target is not a directory.
	SkipMissing bool
}

func (m Mount) isBind() bool { return m.Type == "" }

// String describes the mount for error messages.
func (m Mount) String() string {
	if m.isBind() {
		return m.Source + " at " + m.Target
	}
	return m.Type + " file system at " + m.Target
}

// validateMounts finds mistakes that do not depend on the files of the system.
func validateMounts(mounts []Mount) error {
	for i, m := range mounts {
		switch {
		case !filepath.IsAbs(m.Target):
			return fmt.Errorf("cannot mount %s: the target must be an absolute path", m)
		case m.isBind() && !filepath.IsAbs(m.Source):
			return fmt.Errorf("cannot mount %s: the source must be an absolute path", m)
		case i > 0 && filepath.Clean(m.Target) == "/":
			return fmt.Errorf("cannot mount %s: only the first mount can replace the root directory", m)
		}
		if _, err := formatOptions(m.Options); err != nil {
			return fmt.Errorf("cannot mount %s: %w", m, err)
		}
	}
	return nil
}

// formatOptions converts options to the format that the kernel expects.
func formatOptions(options map[string]string) (string, error) {
	parts := make([]string, 0, len(options))
	for _, name := range slices.Sorted(maps.Keys(options)) {
		value := options[name]
		if strings.Contains(name+value, ",") {
			return "", fmt.Errorf("the option %s=%s must not contain a comma", name, value)
		}
		if value != "" {
			name += "=" + value
		}
		parts = append(parts, name)
	}
	return strings.Join(parts, ","), nil
}

// performMounts carries out mounts in the mount namespace of the current process. It opens all sources first, so that
// no mount can hide the source of another. After that, but before the first mount, it calls the function.
func performMounts(mounts []Mount, prepared func() error) (err error) {
	if err := validateMounts(mounts); err != nil {
		return err
	}
	sources := make([]*os.File, len(mounts))
	defer func() {
		for _, source := range sources {
			source.Close() // allows nil
		}
	}()
	for i, m := range mounts {
		if m.isBind() {
			if sources[i], err = openPath(m.Source); err != nil {
				return fmt.Errorf("cannot mount %s: %w", m, err)
			}
		}
	}
	if err := prepared(); err != nil {
		return err
	}
	if len(mounts) > 0 && filepath.Clean(mounts[0].Target) == "/" {
		detach, rootErr := replaceRoot(mounts[0], sources[0])
		if rootErr != nil {
			return fmt.Errorf("cannot replace the root directory: %w", rootErr)
		}
		defer func() { err = errors.Join(err, detach()) }()
		mounts, sources = mounts[1:], sources[1:]
	}
	for i, m := range mounts {
		if err := performMount(m, sources[i]); err != nil {
			return fmt.Errorf("cannot mount %s: %w", m, err)
		}
	}
	return nil
}

func performMount(m Mount, source *os.File) error {
	if m.SkipMissing {
		err := mountAt(m, source, m.Target)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return nil
		}
		return err
	}
	directory := true
	if m.isBind() {
		info, err := source.Stat()
		if err != nil {
			return err
		}
		directory = info.IsDir()
	}
	if err := createTarget(m.Target, directory); err != nil {
		return err
	}
	return mountAt(m, source, m.Target)
}

// mountAt calls mount for a target that exists.
func mountAt(m Mount, source *os.File, target string) error {
	if m.isBind() {
		return mount(descriptorPath(source), target, "", unix.MS_BIND|unix.MS_REC, "")
	}
	options, err := formatOptions(m.Options)
	if err != nil {
		return err
	}
	name := m.Source
	if name == "" {
		name = m.Type
	}
	return mount(name, target, m.Type, m.Flags, options)
}

// createTarget creates a directory or an empty file on which something can be mounted, if nothing exists there.
func createTarget(path string, directory bool) error {
	if directory {
		return os.MkdirAll(path, createdMode)
	}
	if err := os.MkdirAll(filepath.Dir(path), createdMode); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return nil // It may be a file that cannot be opened, such as a socket.
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o644)
	if err != nil {
		return err
	}
	return file.Close()
}

// replaceRoot replaces the root directory of all processes in the mount namespace. The new one contains /proc. The old
// one remains accessible through open files until the returned function is called.
//
// A file system that is simply mounted at / has no effect on processes that already have a root directory.
func replaceRoot(m Mount, source *os.File) (detach func() error, err error) {
	oldRoot, err := openPath("/")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			oldRoot.Close()
		}
	}()
	if err := mountAt(m, source, stagingDirectory); err != nil {
		return nil, err
	}
	if err := os.Chdir(stagingDirectory); err != nil {
		return nil, err
	}
	// This puts the old root directory on top of the new one, where only its file descriptor leads to it. In this way,
	// the new one does not need a directory for it.
	if err := unix.PivotRoot(".", "."); err != nil {
		return nil, fmt.Errorf("pivot_root: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return nil, err
	}
	if err := mountProc(); err != nil {
		return nil, err
	}
	return func() error {
		defer oldRoot.Close()
		if err := oldRoot.Chdir(); err != nil {
			return fmt.Errorf("cannot access the old root directory: %w", err)
		}
		if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
			return fmt.Errorf("cannot unmount the old root directory: %w", err)
		}
		return os.Chdir("/")
	}, nil
}

// separate replaces a directory, see [Namespace.Separate].
func separate(directory string, without []string) (err error) {
	original, err := openPath(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	defer func() {
		if err != nil {
			err = fmt.Errorf("cannot separate %s from that of the host: %w", directory, err)
		}
	}()
	if err != nil {
		return err
	}
	defer original.Close()
	entries, err := os.ReadDir(descriptorPath(original))
	if err != nil {
		return err
	}
	options := "mode=" + strconv.FormatInt(createdMode, 8)
	if err := mount("tmpfs", directory, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, options); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() || slices.Contains(without, entry.Name()) {
			continue
		}
		target := filepath.Join(directory, entry.Name())
		err := adopt(filepath.Join(descriptorPath(original), entry.Name()), target, entry.Type())
		if errors.Is(err, fs.ErrNotExist) {
			err = os.Remove(target) // The original has disappeared in the meantime.
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// adopt makes a file of the given type appear at a second place. A symbolic link leads to the same path there.
func adopt(source, target string, kind fs.FileMode) error {
	if kind&fs.ModeSymlink != 0 {
		destination, err := os.Readlink(source)
		if err != nil {
			return err
		}
		return os.Symlink(destination, target)
	}
	if err := createTarget(target, kind.IsDir()); err != nil {
		return err
	}
	return mount(source, target, "", unix.MS_BIND|unix.MS_REC, "")
}

// mountProc mounts /proc for the current PID namespace.
func mountProc() error {
	if err := os.MkdirAll("/proc", createdMode); err != nil {
		return err
	}
	return mount("proc", "/proc", "proc", systemMountFlags, "")
}

// mountEtc makes changes to /etc go to another directory, which must contain two empty ones for this purpose.
func mountEtc(directory string, userNamespace bool) error {
	options := "index=off,lowerdir=" + etcDirectory +
		",upperdir=" + escapeOverlayPath(filepath.Join(directory, upperName)) +
		",workdir=" + escapeOverlayPath(filepath.Join(directory, workName))
	if userNamespace {
		// The kernel stores information in extended attributes, for example that a directory has been replaced. In a user
		// namespace, it can use only those of the user.
		err := mount("overlay", etcDirectory, "overlay", 0, "userxattr,"+options)
		if !errors.Is(err, unix.EINVAL) {
			return err
		}
		// Some distributions allowed overlays in user namespaces before Linux 5.11 introduced the option.
	}
	return mount("overlay", etcDirectory, "overlay", 0, options)
}

// escapeOverlayPath escapes the characters that have a special meaning in the options of an overlay.
func escapeOverlayPath(path string) string {
	return strings.NewReplacer(`\`, `\\`, `,`, `\,`).Replace(path)
}

// replaceFile replaces a file or a symbolic link. Programs see either the old or the new content. A symbolic link is not
// followed, because it could lead to a file of the host.
func replaceFile(path string, version File) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("cannot replace %s: %w", path, err)
		}
	}()
	if err := os.MkdirAll(filepath.Dir(path), createdMode); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".pallium-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(file.Name())
		}
	}()
	_, err = file.Write(version.Content) // Until now, only the owner has access.
	err = errors.Join(err, file.Chmod(version.Mode), file.Close())
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func mount(source, target, fileSystem string, flags uintptr, options string) error {
	if err := unix.Mount(source, target, fileSystem, flags, options); err != nil {
		return &os.PathError{Op: "mount", Path: target, Err: err}
	}
	return nil
}

// openPath opens a file only as a location in the file system. This works for all types of files and requires no
// permission for the file itself.
func openPath(path string) (*os.File, error) {
	return os.OpenFile(path, unix.O_PATH|unix.O_CLOEXEC, 0)
}

// descriptorPath returns a path that leads to an open file, even if its own path leads somewhere else in the meantime.
func descriptorPath(file *os.File) string {
	return "/proc/self/fd/" + strconv.Itoa(int(file.Fd()))
}
