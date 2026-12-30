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

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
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
	// Target is the absolute path at which the source or the file system appears. If it does not exist, it is created. If
	// this is not permitted in the directory, a new directory with the same entries takes its place.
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
	// Original says that the source of a bind mount is that of the host, even if it is in /etc. Otherwise, it is the
	// version of the set, which ReplaceFiles can replace, and changes to it are lost at the end.
	Original bool
	// Exact says that neither the source nor the target may contain a symbolic link. A program could have created one in order to
	// get access to another file.
	Exact bool
	// ReadOnly keeps programs from changing the content, except for that of other mounts in it. Targets in it can still be created.
	ReadOnly bool

	// The following fields replace the mount by something similar. In both cases, Type is empty.

	// Link creates a symbolic link at the target, whose text is the source.
	Link bool
	// Deny covers the target with an empty file or directory without permissions, or does nothing if there is no target. It
	// requires a new root directory, and there is no source.
	Deny bool
}

// Cover returns the mounts that make a file of the host appear in place of other ones, as far as these exist. A user who controls
// their directories can change them at any time. A new link must not lead root to another file, so the mounts do not follow any.
func Cover(source string, paths ...string) ([]Mount, error) {
	source, err := filepath.EvalSymlinks(source)
	if err != nil {
		return nil, err
	}
	var mounts []Mount
	for _, path := range paths { // Several ones can lead to the same file.
		target, err := filepath.EvalSymlinks(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(mounts, func(m Mount) bool { return m.Target == target }) {
			mounts = append(mounts, Mount{Source: source, Target: target, Original: true, SkipMissing: true, Exact: true})
		}
	}
	return mounts, nil
}

func (m Mount) isBind() bool { return m.Type == "" && !m.Link && !m.Deny }

// String describes the mount for error messages.
func (m Mount) String() string {
	switch {
	case m.Deny:
		return "nothing at " + m.Target
	case m.Link:
		return "a link to " + m.Source + " at " + m.Target
	case m.isBind():
		return m.Source + " at " + m.Target
	default:
		return m.Type + " file system at " + m.Target
	}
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
		case (m.Link || m.Deny) && (filepath.Clean(m.Target) == "/" || m.Type != "" || m.Link == m.Deny):
			return fmt.Errorf("cannot mount %s: the fields contradict each other", m)
		case m.ReadOnly && (m.Link || m.Deny):
			return fmt.Errorf("cannot mount %s: the fields contradict each other", m)
		case m.Deny && !replacesRoot(mounts):
			return fmt.Errorf("cannot mount %s: this requires a new root directory", m)
		}
		if _, err := formatOptions(m.Options); err != nil {
			return fmt.Errorf("cannot mount %s: %w", m, err)
		}
	}
	return nil
}

// replacesRoot says whether the first mount replaces the root directory.
func replacesRoot(mounts []Mount) bool {
	return len(mounts) > 0 && filepath.Clean(mounts[0].Target) == "/"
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

// mounter carries out mounts in the mount namespace of the current process. The sources are opened before the first mount, so
// that no mount can hide the source of another.
type mounter struct {
	mounts  []Mount
	sources []*os.File // of the bind mounts, otherwise nil
	// denied is an empty file without permissions. It exists only if there is a mount that needs it.
	denied *os.File
	targets
}

func newMounter(mounts []Mount) (*mounter, error) {
	return &mounter{mounts: mounts, sources: make([]*os.File, len(mounts))}, validateMounts(mounts)
}

func (m *mounter) close() {
	for _, file := range slices.Concat(m.sources, m.substitutes, []*os.File{m.denied}) {
		file.Close() // allows nil
	}
}

// open opens either the sources that must be those of the host, or the other ones.
func (m *mounter) open(original bool) (err error) {
	for i, instruction := range m.mounts {
		if instruction.isBind() && instruction.Original == original {
			if instruction.Exact {
				m.sources[i], err = openTarget(instruction.Source, true, nil)
			} else {
				m.sources[i], err = openPath(instruction.Source)
			}
			if err != nil {
				return fmt.Errorf("cannot mount %s: %w", instruction, err)
			}
		}
	}
	return nil
}

// performMounts carries out mounts in addition to those that already exist.
func performMounts(mounts []Mount) error {
	m, err := newMounter(mounts)
	if err != nil {
		return err
	}
	defer m.close()
	if err := errors.Join(m.open(true), m.open(false)); err != nil {
		return err
	}
	return m.perform()
}

// perform carries out the mounts. All sources must be open.
func (m *mounter) perform() (err error) {
	mounts, sources := m.mounts, m.sources
	if replacesRoot(mounts) {
		detach, rootErr := replaceRoot(mounts[0], sources[0])
		if rootErr != nil {
			return fmt.Errorf("cannot replace the root directory: %w", rootErr)
		}
		defer func() { err = errors.Join(err, detach()) }()
		mounts, sources = mounts[1:], sources[1:]
	}
	remove, err := m.createDenied()
	if err != nil {
		return fmt.Errorf("cannot create a file without permissions: %w", err)
	}
	for i, instruction := range mounts {
		if err := m.performSingle(instruction, sources[i]); err != nil {
			return errors.Join(fmt.Errorf("cannot mount %s: %w", instruction, err), remove())
		}
	}
	if err := remove(); err != nil {
		return fmt.Errorf("cannot remove a file without permissions: %w", err)
	}
	return m.finish()
}

// finish keeps programs from changing what must remain as it is. Until now, further targets could be necessary there.
func (m *mounter) finish() error {
	for _, instruction := range m.mounts {
		if !instruction.ReadOnly {
			continue
		}
		target, err := openTarget(instruction.Target, instruction.Exact, nil)
		if err == nil {
			err = makeReadOnly(target)
			target.Close()
		}
		if err != nil {
			return fmt.Errorf("cannot make %s read-only: %w", instruction.Target, err)
		}
	}
	for _, directory := range m.substitutes {
		if err := makeReadOnly(directory); err != nil {
			return fmt.Errorf("cannot make the substitute for a directory read-only: %w", err)
		}
	}
	return nil
}

// makeReadOnly changes the mount to which an open directory or file belongs. It keeps the other settings, some of which the kernel
// does not permit to remove.
func makeReadOnly(target *os.File) error {
	var system unix.Statfs_t
	if err := unix.Fstatfs(int(target.Fd()), &system); err != nil {
		return os.NewSyscallError("fstatfs", err)
	}
	flags := uintptr(system.Flags) & (unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC) // These have the same values here.
	return mount("", sysutil.DescriptorPath(target), "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY|flags, "")
}

func (m *mounter) performSingle(instruction Mount, source *os.File) error {
	switch {
	case instruction.Link:
		return m.createLink(instruction.Source, instruction.Target, instruction.Exact)
	case instruction.Deny:
		return deny(instruction, m.denied)
	case instruction.SkipMissing:
		err := cover(instruction, source)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return nil
		}
		return err
	}
	directory := true
	if instruction.isBind() {
		info, err := source.Stat()
		if err != nil {
			return err
		}
		directory = info.IsDir()
	}
	target, err := m.create(instruction.Target, directory, instruction.Exact)
	if err != nil {
		return err
	}
	defer target.Close()
	return mountOn(instruction, source, target)
}

// cover carries out a mount only if there is something at its target.
func cover(m Mount, source *os.File) error {
	target, err := openTarget(m.Target, m.Exact, nil)
	if err != nil {
		return err
	}
	defer target.Close()
	return mountOn(m, source, target)
}

// mountOn carries out a mount at an open file or directory. The caller knows its path, so the error does not contain it.
func mountOn(m Mount, source, target *os.File) error {
	err := mountAt(m, source, sysutil.DescriptorPath(target))
	switch {
	case errors.Is(err, unix.ENODEV):
		return fmt.Errorf("the kernel does not support this type of file system: %w", unix.ENODEV)
	case err != nil:
		return errors.Unwrap(err)
	}
	return nil
}

// mountAt calls mount for a target that exists.
func mountAt(m Mount, source *os.File, target string) error {
	if m.isBind() {
		return mount(sysutil.DescriptorPath(source), target, "", unix.MS_BIND|unix.MS_REC, "")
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

// createDenied creates a file that nobody can read or change, not even its owner, if there is a mount that needs it. The file is in
// a file system of its own, which has to exist until the file has been mounted elsewhere. After that, call the returned function.
//
// The place of this file system is in the new root directory. In the old one, it would become a part of the bind mounts whose source
// contains this place.
func (m *mounter) createDenied() (remove func() error, err error) {
	if !slices.ContainsFunc(m.mounts, func(m Mount) bool { return m.Deny }) {
		return func() error { return nil }, nil
	}
	directory, err := os.MkdirTemp("/", ".pallium-")
	if err != nil {
		return nil, err
	}
	if err := mount("tmpfs", directory, "tmpfs", systemMountFlags, "mode=0700"); err != nil {
		return nil, errors.Join(err, os.Remove(directory))
	}
	remove = func() error {
		// Until now, its files are open.
		return errors.Join(os.NewSyscallError("umount", unix.Unmount(directory, unix.MNT_DETACH)), os.Remove(directory))
	}
	path := filepath.Join(directory, "denied")
	err = os.WriteFile(path, nil, 0)
	if err == nil {
		err = mount("", directory, "", unix.MS_REMOUNT|unix.MS_RDONLY|systemMountFlags, "")
	}
	if err == nil {
		m.denied, err = openPath(path)
	}
	if err != nil {
		return nil, errors.Join(err, remove())
	}
	return remove, nil
}

// deny covers a file or directory, if it exists. Programs that run as root can open the replacement, but it is empty.
func deny(m Mount, replacement *os.File) error {
	target, err := openTarget(m.Target, m.Exact, nil)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return nil
	}
	if err != nil {
		return err
	}
	defer target.Close()
	info, err := target.Stat()
	if err != nil {
		return err
	}
	if info.IsDir() {
		return mount("tmpfs", sysutil.DescriptorPath(target), "tmpfs", systemMountFlags|unix.MS_RDONLY, "mode=0000")
	}
	return mount(sysutil.DescriptorPath(replacement), sysutil.DescriptorPath(target), "", unix.MS_BIND, "")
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
func separate(directory string, without []string) error {
	original, err := openPath(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		defer original.Close()
		var replacement *os.File
		replacement, err = mirror(original, createdMode, func(entry fs.DirEntry) bool {
			return !entry.Type().IsRegular() && !slices.Contains(without, entry.Name())
		})
		replacement.Close() // allows nil
	}
	if err != nil {
		return fmt.Errorf("cannot separate %s from that of the host: %w", directory, err)
	}
	return nil
}

// mirror covers a directory with a new one that contains the same entries, or only some of them, and returns the new one. What
// programs create in it is not visible for the host.
func mirror(original *os.File, mode uint32, include func(fs.DirEntry) bool) (_ *os.File, err error) {
	path, err := os.Readlink(sysutil.DescriptorPath(original))
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(sysutil.DescriptorPath(original))
	if err != nil {
		return nil, err
	}
	options := "mode=" + strconv.FormatUint(uint64(mode), 8)
	if err := mount("tmpfs", sysutil.DescriptorPath(original), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, options); err != nil {
		return nil, err
	}
	replacement, err := openTarget(path, true, nil) // From now on, the path leads there.
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			replacement.Close()
		}
	}()
	for _, entry := range entries {
		if include(entry) {
			if err := adopt(original, replacement, entry.Name()); err != nil {
				return nil, err
			}
		}
	}
	return replacement, nil
}

// adopt makes an entry of a directory appear in another one, unless it has disappeared in the meantime. A symbolic link leads to
// the same path there.
func adopt(from, to *os.File, name string) error {
	source, err := openEntry(from, name)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return &fs.PathError{Op: "open", Path: name, Err: err}
	}
	defer source.Close()
	text, isLink, err := readLink(source)
	if err != nil {
		return &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	if isLink {
		return os.NewSyscallError("symlinkat", unix.Symlinkat(text, int(to.Fd()), name))
	}
	info, err := source.Stat()
	if err != nil {
		return err
	}
	if err := createAs(0, 0, to, createEntry(name, info.IsDir())); err != nil {
		return &fs.PathError{Op: "create", Path: name, Err: err}
	}
	target, err := openEntry(to, name)
	if err != nil {
		return &fs.PathError{Op: "open", Path: name, Err: err}
	}
	defer target.Close()
	return mount(sysutil.DescriptorPath(source), sysutil.DescriptorPath(target), "", unix.MS_BIND|unix.MS_REC, "")
}

// mountProc mounts /proc for the current PID namespace.
func mountProc() error {
	if err := os.MkdirAll("/proc", createdMode); err != nil {
		return err
	}
	return mount("proc", "/proc", "proc", systemMountFlags, "")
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
