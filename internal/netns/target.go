package netns

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// maxLinks is the maximum number of symbolic links on the way to a target. It is the same as that of the kernel.
const maxLinks = 40

// targets creates the places of mounts.
type targets struct {
	// substitutes are open directories that have taken the place of others in which nothing can be created.
	substitutes []*os.File
}

// create opens the place of a mount. If necessary, it creates the directories on the way and, at the end, another directory or an
// empty file. For exact, see [Mount.Exact].
func (t *targets) create(path string, directory, exact bool) (*os.File, error) {
	return openTarget(path, exact, func(parent *os.File, name string, last bool) (*os.File, error) {
		return t.createIn(parent, createEntry(name, directory || !last))
	})
}

// createEntry returns a function that creates a directory or an empty file.
func createEntry(name string, directory bool) func(parent int) error {
	return func(parent int) error {
		if directory {
			return unix.Mkdirat(parent, name, createdMode)
		}
		file, err := unix.Openat(parent, name, unix.O_CREAT|unix.O_EXCL|unix.O_RDONLY|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return err
		}
		return unix.Close(file)
	}
}

// createIn calls a function that creates something in a directory. If this is not permitted, a new directory with the same entries
// takes its place. The result is the directory that is there afterwards, even if there is an error.
func (t *targets) createIn(directory *os.File, create func(parent int) error) (*os.File, error) {
	// The user to whom the directory belongs can change it at any time. Root therefore has no more permissions than this user
	// meanwhile, and the new file belongs to them.
	owner, err := status(directory)
	if err != nil {
		return directory, err
	}
	err = createAs(owner.Uid, owner.Gid, directory, create)
	if !isForbidden(err) {
		return directory, err
	}
	if path, pathErr := os.Readlink(sysutil.DescriptorPath(directory)); pathErr != nil || path == "/" {
		return directory, err
	}
	// Programs do not lose anything if a new directory takes the place of one in which nothing can be created, because they do not
	// have more permissions than this process.
	replacement, err := substitute(directory)
	if err != nil {
		return directory, err
	}
	second, err := openPath(sysutil.DescriptorPath(replacement))
	if err != nil {
		return directory, errors.Join(err, replacement.Close())
	}
	t.substitutes = append(t.substitutes, second)
	directory.Close()
	return replacement, createAs(0, 0, replacement, create)
}

// createAs calls a function that creates something in a directory with the permissions of a user. For root, these are those of this
// process.
func createAs(uid, gid uint32, directory *os.File, create func(parent int) error) error {
	return sysutil.OnNewThread(func() error {
		// The umask comes from the user who has started the session, but other users can need the file, too.
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			return err
		}
		unix.Umask(0)
		if uid != 0 { // In a user namespace, this has no effect, because the user does not exist there.
			unix.Setfsgid(int(gid))
			unix.Setfsuid(int(uid))
		}
		return create(int(directory.Fd()))
	})
}

func status(file *os.File) (unix.Stat_t, error) {
	var status unix.Stat_t
	err := unix.Fstat(int(file.Fd()), &status)
	return status, os.NewSyscallError("fstat", err)
}

// createLink creates a symbolic link and the directories on the way to it. It is no error if the same link already exists.
func (t *targets) createLink(text, path string, exact bool) error {
	parent, err := t.create(filepath.Dir(path), true, exact)
	if err != nil {
		return err
	}
	name := filepath.Base(path)
	parent, err = t.createIn(parent, func(fd int) error { return unix.Symlinkat(text, fd, name) })
	//lint:ignore SA5001 The function returns a directory even if there is an error.
	defer parent.Close()
	if err == unix.EEXIST && linkIn(parent, name) == text {
		return nil
	}
	if err != nil {
		return &os.LinkError{Op: "symlink", Old: text, New: path, Err: err}
	}
	return nil
}

// linkIn returns the text of a symbolic link in a directory, or an empty string if there is none.
func linkIn(directory *os.File, name string) string {
	entry, err := openEntry(directory, name)
	if err != nil {
		return ""
	}
	defer entry.Close()
	text, _, _ := readLink(entry)
	return text
}

// isForbidden says whether an error means that this process cannot create anything in a directory.
func isForbidden(err error) bool {
	return errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EROFS)
}

// openTarget opens a file or directory as a location in the file system. For everything on the way that does not exist, it calls
// the given function, unless it is nil. The function returns the directory that is there afterwards, even if there is an error. If
// the path must be exact, a symbolic link is an error.
//
// In contrast to the kernel, it does not follow the symbolic links in /proc. Those in /proc/self/fd could lead out of the
// root directory, because this process has opened files of the host. A program of a former session can have prepared a path
// to them in a directory that it could change, such as the home directory of a virtual user.
func openTarget(
	path string, exact bool, create func(parent *os.File, name string, last bool) (*os.File, error),
) (_ *os.File, err error) {
	directory, err := openPath("/")
	if err != nil {
		return nil, err
	}
	where := "/" // the path of the directory without symbolic links
	defer func() {
		if err != nil {
			directory.Close()
			err = &fs.PathError{Op: "open", Path: path, Err: err}
		}
	}()
	move := func(path string) error {
		next, err := openPath(path)
		if err == nil {
			directory.Close()
			directory, where = next, path
		}
		return err
	}
	names := splitPath(path)
	for links := 0; len(names) > 0; {
		name := names[0]
		names = names[1:]
		if name == ".." {
			if err := move(filepath.Dir(where)); err != nil {
				return nil, err
			}
			continue
		}
		next, openErr := openEntry(directory, name)
		if openErr == unix.ENOENT && create != nil {
			directory, openErr = create(directory, name, len(names) == 0)
			if openErr == nil {
				next, openErr = openEntry(directory, name)
			}
		}
		if openErr != nil {
			return nil, openErr
		}
		text, isLink, err := readLink(next)
		if err != nil {
			next.Close()
			return nil, err
		}
		if !isLink {
			directory.Close()
			directory, where = next, filepath.Join(where, name)
			continue
		}
		next.Close()
		if exact {
			return nil, fmt.Errorf("%s is a symbolic link, which a program could have created. Remove it, or use the path to which it leads", filepath.Join(where, name))
		}
		if links++; links > maxLinks {
			return nil, unix.ELOOP
		}
		if filepath.IsAbs(text) {
			if err := move("/"); err != nil {
				return nil, err
			}
		}
		names = append(splitPath(text), names...)
	}
	return directory, nil
}

// splitPath returns the names in a path.
func splitPath(path string) []string {
	return slices.DeleteFunc(strings.Split(path, "/"), func(name string) bool { return name == "" || name == "." })
}

// openEntry opens an entry of a directory, even if it is a symbolic link. The error is a number.
func openEntry(directory *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// readLink returns the text of a symbolic link that has been opened. Those of the kernel in /proc are an error.
func readLink(file *os.File) (text string, isLink bool, err error) {
	info, err := file.Stat()
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		return "", false, err
	}
	var system unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &system); err != nil {
		return "", true, err
	}
	if system.Type == unix.PROC_SUPER_MAGIC {
		return "", true, unix.ELOOP
	}
	buffer := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(int(file.Fd()), "", buffer)
	return string(buffer[:max(n, 0)]), true, err
}

// substitute covers a directory with a new one that contains the same entries and has the same owner and permissions. It returns
// the new one.
func substitute(directory *os.File) (*os.File, error) {
	original, err := status(directory)
	if err != nil {
		return nil, err
	}
	replacement, err := mirror(directory, original.Mode&^unix.S_IFMT, func(fs.DirEntry) bool { return true })
	if err != nil {
		return nil, err
	}
	// In a user namespace, most of the users do not exist. Then, this is an error, and nothing changes.
	err = unix.Fchownat(int(replacement.Fd()), "", int(original.Uid), int(original.Gid), unix.AT_EMPTY_PATH)
	if err != nil && err != unix.EINVAL {
		replacement.Close()
		return nil, os.NewSyscallError("fchownat", err)
	}
	return replacement, nil
}
