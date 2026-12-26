package netns

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// maxLinks is the maximum number of symbolic links on the way to a target. It is the same as that of the kernel.
const maxLinks = 40

// createTarget opens the place of a mount. If necessary, it creates the directories on the way and, at the end, another
// directory or an empty file.
func createTarget(path string, directory bool) (*os.File, error) {
	return openTarget(path, func(parent *os.File, name string, last bool) error {
		if directory || !last {
			if err := unix.Mkdirat(int(parent.Fd()), name, createdMode); err != nil {
				return err
			}
			// The umask comes from the user who has started the session, but other users can need the directory, too.
			return unix.Fchmodat(int(parent.Fd()), name, createdMode, 0)
		}
		fd, err := unix.Openat(int(parent.Fd()), name, unix.O_CREAT|unix.O_EXCL|unix.O_RDONLY|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return err
		}
		return unix.Close(fd)
	})
}

// createLink creates a symbolic link and the directories on the way to it.
func createLink(text, path string) error {
	parent, err := createTarget(filepath.Dir(path), true)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := unix.Symlinkat(text, int(parent.Fd()), filepath.Base(path)); err != nil {
		return &os.LinkError{Op: "symlink", Old: text, New: path, Err: err}
	}
	return nil
}

// openTarget opens a file or directory as a location in the file system. It calls the given function for everything on
// the way that does not exist, unless the function is nil.
//
// In contrast to the kernel, it does not follow the symbolic links in /proc. Those in /proc/self/fd could lead out of the
// root directory, because this process has opened files of the host. A program of a former session can have prepared a path
// to them in a directory that it could change, such as the home directory of a virtual user.
func openTarget(path string, create func(parent *os.File, name string, last bool) error) (_ *os.File, err error) {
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
			openErr = create(directory, name, len(names) == 0)
			if where != "/" && slices.Contains([]error{unix.EACCES, unix.EPERM, unix.EROFS}, openErr) {
				// Programs do not lose anything if a new directory takes the place of one in which nothing can be created, because they
				// do not have more permissions than this process.
				if err := errors.Join(substitute(directory, where), move(where)); err != nil {
					return nil, err
				}
				openErr = create(directory, name, len(names) == 0)
			}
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

// substitute covers a directory with a new one that contains the same entries.
func substitute(directory *os.File, path string) error {
	info, err := directory.Stat()
	if err != nil {
		return err
	}
	return mirror(path, info.Mode(), func(fs.DirEntry) bool { return true })
}
