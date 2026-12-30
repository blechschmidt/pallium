package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// chunkSize is the number of bytes that are copied until the context is checked again.
const chunkSize = 16 << 20

// newDirectoryMode keeps others out of a directory until it is complete.
const newDirectoryMode fs.FileMode = 0o700

// Copy copies a file, or a directory if recursive is true. If the destination is an existing directory, the copy gets
// the name of the source in it.
//
// Symbolic links are followed, so the copy contains the files that they refer to. New files get the permissions of the
// original files, apart from those that the umask removes and the bits that change the user of a program. An existing
// file is overwritten, but an existing directory is not. If parts of a directory cannot be copied, the result is an
// error, but the remaining parts exist.
func Copy(ctx context.Context, source, destination Location, recursive bool) error {
	file, err := source.open(unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	destination, _, err = destination.inDirectory(source)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return copyFile(ctx, file, info, source, destination)
	}
	if !recursive {
		return fmt.Errorf("%s is a directory, which can only be copied recursively", source)
	}
	umask, err := sysutil.Umask()
	if err != nil {
		return err
	}
	target, err := destination.entry()
	if err != nil {
		return err
	}
	defer target.close()
	parent, err := target.openRoot()
	if err != nil {
		return err
	}
	defer parent.Close()
	t := &tree{ctx: ctx, source: source, destination: destination, followLinks: true, umask: fs.FileMode(umask).Perm()}
	err = t.copyDirectory(file, "", nil, parent, target.name)
	return errors.Join(append(t.errs, err)...)
}

// CopyContent copies everything that is in a directory to another one, which can be opened with O_PATH. It treats symbolic links
// and permissions in the same way as Copy, except that links to missing files are copied as they are, because they can be meant
// for the new directory.
//
// Files that already exist in the new directory remain as they are. Existing directories get the files that they lack and the
// permissions of the original, unless they belong to another file system. If skipUnreadable is true, files and directories that the
// current user must not read are left out. Otherwise, they are errors.
func CopyContent(ctx context.Context, source Location, target *os.File, skipUnreadable bool) error {
	directory, err := source.open(unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer directory.Close()
	info, err := directory.Stat()
	if err != nil {
		return pathError("examine", source, err)
	}
	destination := Location{Path: target.Name()}
	root, err := os.OpenRoot(sysutil.DescriptorPath(target))
	if err != nil {
		return pathError("open", destination, err)
	}
	defer root.Close()
	umask, err := sysutil.Umask()
	if err != nil {
		return err
	}
	t := &tree{
		ctx: ctx, source: source, destination: destination, followLinks: true, keepBroken: true, keepExisting: true,
		skipUnreadable: skipUnreadable, umask: fs.FileMode(umask).Perm(),
	}
	if t.top, err = root.Stat("."); err != nil {
		return pathError("examine", destination, err)
	}
	err = t.copyEntries(directory, "", []fs.FileInfo{info}, root)
	return errors.Join(append(t.errs, err)...)
}

// copyFile copies a single file. The destination can be a symbolic link to another file.
func copyFile(ctx context.Context, file *os.File, info fs.FileInfo, source, destination Location) error {
	if source.Root != nil && !info.Mode().IsRegular() {
		return pathError("copy", source, errNotRegular)
	}
	// Not even root may open the files of others in directories like /tmp if the flags would permit to create a new one.
	target, err := destination.open(unix.O_WRONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		target, err = destination.open(unix.O_WRONLY|unix.O_CREAT, info.Mode())
	}
	if err != nil {
		return err
	}
	defer target.Close()
	existing, err := target.Stat()
	switch {
	case err != nil:
		return pathError("examine", destination, err)
	case os.SameFile(info, existing):
		return sameFileError(source, destination)
	case destination.Root == nil:
	case !existing.Mode().IsRegular():
		return pathError("open", destination, errNotRegular)
	case isPartOfKernel(target):
		return pathError("open", destination, errKernel)
	}
	if err := copyContent(ctx, target, file, destination, source); err != nil {
		return err
	}
	if existing.Mode().IsRegular() {
		// This comes last, because both can be the same file without looking like it: the directory /etc of a session shows the files
		// of the host as if they were on another file system. The file would be empty before anybody has read it.
		size, err := target.Seek(0, io.SeekCurrent)
		if err == nil {
			err = target.Truncate(size)
		}
		if err != nil {
			return pathError("truncate", destination, err)
		}
	}
	return complete(target, destination)
}

// isPartOfKernel says whether a file is in a file system with settings of the kernel. Programs on gVisor do not see those of the
// real kernel, but they could create a link to one of them, for example in /proc/sys.
func isPartOfKernel(file *os.File) bool {
	var system unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &system); err != nil {
		return true
	}
	return slices.Contains([]uint32{
		unix.PROC_SUPER_MAGIC, unix.SYSFS_MAGIC, unix.CGROUP_SUPER_MAGIC, unix.CGROUP2_SUPER_MAGIC, unix.DEBUGFS_MAGIC, unix.TRACEFS_MAGIC,
		unix.SECURITYFS_MAGIC, unix.SELINUX_MAGIC, unix.BPF_FS_MAGIC, unix.BINFMTFS_MAGIC, unix.EFIVARFS_MAGIC,
	}, uint32(system.Type))
}

func sameFileError(source, destination Location) error {
	return fmt.Errorf("%s and %s are the same file", source, destination)
}

// copyContent copies everything until the end of the source. The locations are for messages.
func copyContent(ctx context.Context, target, source *os.File, to, from Location) error {
	for {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		_, err := io.CopyN(target, source, chunkSize)
		switch pathErr, _ := errors.AsType[*fs.PathError](err); {
		case err == nil:
		case err == io.EOF:
			return nil
		case pathErr != nil && pathErr.Op == "read":
			return pathError("read", from, err)
		default:
			return pathError("write", to, err)
		}
	}
}

// complete closes a file that has got its whole content.
func complete(target *os.File, location Location) error {
	if err := target.Close(); err != nil { // This can be the first report of a failed write.
		return pathError("write", location, err)
	}
	return nil
}

// tree copies the content of a directory. All new files are created through descriptors of their directories, so that
// nobody can redirect them with a symbolic link.
type tree struct {
	ctx                 context.Context
	source, destination Location
	// followLinks replaces symbolic links by the files that they refer to. In this case, an error does not keep the
	// remaining files from being copied.
	followLinks bool
	// keepBroken makes an exception for links to missing files.
	keepBroken bool
	// keepExisting leaves out files that already exist, and adds files to existing directories. Otherwise, they are errors.
	keepExisting bool
	// skipUnreadable leaves out what the current user must not read.
	skipUnreadable bool
	// umask contains the permissions that the new files do not get.
	umask fs.FileMode

	// top is the new directory. It can be inside the source.
	top  fs.FileInfo
	errs []error
}

// from returns the location of a file in the source. The path is empty for the source itself, or starts with a slash.
func (t *tree) from(path string) Location { return below(t.source, path) }

// to returns the location of the copy.
func (t *tree) to(path string) Location { return below(t.destination, path) }

func below(directory Location, path string) Location {
	if path == "" {
		return directory
	}
	directory.Path = strings.TrimRight(directory.Path, "/") + path
	return directory
}

// copyEntry copies an entry of a directory. The ancestors are the directories on the way to it.
func (t *tree) copyEntry(directory *os.File, name, path string, ancestors []fs.FileInfo, target *os.Root, newName string) error {
	if len(path) >= unix.PathMax { // Programs in a sandbox could create a tree for which neither memory nor file descriptors suffice.
		return pathError("open", t.from(path), unix.ENAMETOOLONG)
	}
	file, err := find(t.source, func() (*os.File, error) { return openAt(directory, name, unix.O_RDONLY) })
	switch {
	case err == unix.ELOOP && t.followLinks:
		// The directory is not enough to resolve the link, because it can lead to any other directory of the source.
		file, err = t.from(path).open(unix.O_RDONLY, 0)
		if t.keepBroken && errors.Is(err, fs.ErrNotExist) {
			return t.copyLink(directory, name, path, target, newName)
		}
		if t.skipUnreadable && errors.Is(err, unix.EACCES) {
			return nil
		}
		if err != nil {
			return err
		}
	case err == unix.ELOOP:
		return t.copyLink(directory, name, path, target, newName)
	case err == unix.EACCES && t.skipUnreadable:
		return nil
	case err != nil:
		return pathError("open", t.from(path), err)
	}
	defer file.Close()
	info, err := file.Stat()
	switch {
	case err != nil:
		return pathError("examine", t.from(path), err)
	case info.IsDir():
		return t.copyDirectory(file, path, ancestors, target, newName)
	case !info.Mode().IsRegular():
		return pathError("copy", t.from(path), errNotRegular)
	}
	return t.copyRegular(file, info, path, target, newName)
}

func (t *tree) copyLink(directory *os.File, name, path string, target *os.Root, newName string) error {
	buffer := make([]byte, unix.PathMax)
	length, err := find(t.source, func() (int, error) { return unix.Readlinkat(int(directory.Fd()), name, buffer) })
	if err != nil {
		return pathError("read", t.from(path), err)
	}
	if err := t.destination.access(func() error { return target.Symlink(string(buffer[:length]), newName) }); err != nil {
		return pathError("create", t.to(path), err)
	}
	return nil
}

func (t *tree) copyRegular(source *os.File, info fs.FileInfo, path string, target *os.Root, name string) error {
	mode := info.Mode().Perm() &^ t.umask
	file, err := find(t.destination, func() (*os.File, error) {
		return target.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	})
	if err != nil {
		return pathError("create", t.to(path), err)
	}
	defer file.Close()
	if err := file.Chmod(mode); err != nil { // The kernel has applied the umask of the process.
		return pathError("change the permissions of", t.to(path), err)
	}
	if err := copyContent(t.ctx, file, source, t.to(path), t.from(path)); err != nil {
		return err
	}
	if err := complete(file, t.to(path)); err != nil {
		return err
	}
	if err := t.destination.access(func() error { return target.Chtimes(name, time.Time{}, info.ModTime()) }); err != nil {
		return pathError("change the time of", t.to(path), err)
	}
	return nil
}

func (t *tree) copyDirectory(source *os.File, path string, ancestors []fs.FileInfo, parent *os.Root, name string) error {
	info, err := source.Stat()
	if err != nil {
		return pathError("examine", t.from(path), err)
	}
	isSame := func(other fs.FileInfo) bool { return os.SameFile(info, other) }
	switch {
	case t.top != nil && isSame(t.top):
		return intoItselfError(t.from(path))
	case slices.ContainsFunc(ancestors, isSame):
		return fmt.Errorf("%s: the link leads to a directory that contains it", t.from(path))
	}
	err = t.destination.access(func() error { return parent.Mkdir(name, newDirectoryMode) })
	if t.keepExisting && errors.Is(err, fs.ErrExist) {
		var existing fs.FileInfo
		if existing, err = parent.Lstat(name); err == nil && !(existing.IsDir() && deviceOf(existing) == deviceOf(t.top)) {
			return nil
		}
	}
	if err != nil {
		return pathError("create", t.to(path), err)
	}
	target, err := find(t.destination, func() (*os.Root, error) { return openNewDirectory(parent, name) })
	if err != nil {
		return pathError("open", t.to(path), err)
	}
	defer target.Close()
	if t.top == nil {
		// The names in the source are read afterwards. Otherwise, a move into the source would delete the copy, too.
		if t.top, err = find(t.destination, func() (fs.FileInfo, error) { return target.Stat(".") }); err != nil {
			return pathError("examine", t.to(path), err)
		}
	}
	if err := t.copyEntries(source, path, append(ancestors, info), target); err != nil {
		return err
	}
	if err := t.destination.access(func() error { return target.Chtimes(".", time.Time{}, info.ModTime()) }); err != nil {
		return pathError("change the time of", t.to(path), err)
	}
	// This is the last step, because the owner may have no access to the directory after that.
	if err := t.destination.access(func() error { return target.Chmod(".", info.Mode().Perm()&^t.umask) }); err != nil {
		return pathError("change the permissions of", t.to(path), err)
	}
	return nil
}

// openNewDirectory opens a directory that this process has just created. A program in the sandbox could have replaced it by a
// named pipe, for whose other end [os.Root.OpenRoot] would wait.
func openNewDirectory(parent *os.Root, name string) (*os.Root, error) {
	directory, err := parent.OpenFile(name, unix.O_DIRECTORY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	return os.OpenRoot(sysutil.DescriptorPath(directory))
}

// copyEntries copies everything that is in a directory. The ancestors include the directory itself.
func (t *tree) copyEntries(source *os.File, path string, ancestors []fs.FileInfo, target *os.Root) error {
	names, err := source.Readdirnames(-1)
	if err != nil {
		return pathError("read", t.from(path), err)
	}
	slices.Sort(names)
	for _, name := range names {
		if err := context.Cause(t.ctx); err != nil {
			return err
		}
		err := t.copyEntry(source, name, path+"/"+name, ancestors, target, name)
		switch {
		case err == nil, t.keepExisting && errors.Is(err, fs.ErrExist):
		case !t.followLinks, t.ctx.Err() != nil:
			return err
		default:
			t.errs = append(t.errs, err)
		}
	}
	return nil
}

func deviceOf(info fs.FileInfo) uint64 { return uint64(info.Sys().(*syscall.Stat_t).Dev) }

func intoItselfError(location Location) error {
	return fmt.Errorf("%s: a directory cannot be copied or moved into itself", location)
}
