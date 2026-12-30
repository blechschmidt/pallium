// Package transfer copies and moves files between the host and the sandboxes of sessions.
//
// The programs in a sandbox control its files and can change them at any time. Hence, a path in a sandbox is always
// resolved by the kernel relative to the root directory of the sandbox, so that no symbolic link in it leads to a file
// of the host. Only the caller has access to both sides.
//
// However, a sandbox can contain files of the host itself, such as /usr. If root copies a file to a program of another
// user, this program must not be able to redirect it to such a file with a link, see [Location.Access].
package transfer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// maxAttempts limits how often a path in a sandbox is resolved again because a program has moved a directory meanwhile.
const maxAttempts = 100

var (
	errNoOpenat2 = errors.New("the files of a sandbox are not accessible without the system call openat2: it requires " +
		"Linux 5.6, and some containers and services block it")
	errNotRegular = errors.New("not a regular file")
	errKernel     = errors.New("this is not a file, but a setting of the kernel")
)

// Location is the path of a file on the host or in a sandbox.
type Location struct {
	// Root is the root directory of the sandbox. If it is nil, the file is on the host. Locations in the same sandbox should
	// have the same one, because a file can only be renamed in this case.
	Root *os.File
	// Path is the path as the host or the sandbox sees it. In a sandbox, relative paths start in the root directory.
	Path string
	// Access calls a function with the access rights of the user who runs the programs in the sandbox. It is nil if this is
	// the current user.
	Access func(f func() error) error
}

// String describes the location for messages.
func (l Location) String() string {
	if l.Root != nil {
		return l.Path + " in the sandbox"
	}
	return l.Path
}

// access calls a function that looks up, creates, changes or deletes a file by its name.
func (l Location) access(f func() error) error {
	if l.Access == nil {
		return f()
	}
	return l.Access(f)
}

// find does the same with a function that has a result.
func find[T any](l Location, f func() (T, error)) (result T, err error) {
	err = l.access(func() error {
		result, err = f()
		return err
	})
	return result, err
}

// OpenDirectory opens the directory with O_PATH, which does not require permissions for the directory itself.
func (l Location) OpenDirectory() (*os.File, error) { return l.open(unix.O_PATH|unix.O_DIRECTORY, 0) }

// open opens the file with flags of open(2). It never waits, for example for the other end of a named pipe.
func (l Location) open(flags int, mode fs.FileMode) (*os.File, error) {
	return find(l, func() (*os.File, error) { return l.resolve(flags, mode) })
}

func (l Location) resolve(flags int, mode fs.FileMode) (*os.File, error) {
	flags = completeFlags(flags)
	how := &unix.OpenHow{
		Flags: uint64(flags), Mode: uint64(mode.Perm()), Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	}
	for attempt := 1; ; attempt++ {
		var fd int
		var err error
		if l.Root == nil {
			fd, err = unix.Open(l.Path, flags, uint32(mode.Perm()))
		} else {
			fd, err = unix.Openat2(int(l.Root.Fd()), l.Path, how)
		}
		switch {
		case err == nil:
			return os.NewFile(uintptr(fd), l.Path), nil
		case err == unix.EINTR, err == unix.EAGAIN && attempt < maxAttempts:
			continue
		case err == unix.ENOSYS:
			return nil, errNoOpenat2
		}
		return nil, pathError("open", l, err)
	}
}

// openAt opens an entry of a directory. If it is a symbolic link, the error is ELOOP, unless the flags contain O_PATH.
func openAt(directory *os.File, name string, flags int) (*os.File, error) {
	for {
		fd, err := unix.Openat(int(directory.Fd()), name, completeFlags(flags|unix.O_NOFOLLOW), 0)
		if err == nil {
			return os.NewFile(uintptr(fd), name), nil
		}
		if err != unix.EINTR {
			return nil, err
		}
	}
}

func completeFlags(flags int) int {
	if flags&unix.O_PATH == 0 { // openat2 does not permit this combination.
		flags |= unix.O_NONBLOCK | unix.O_NOCTTY
	}
	return flags | unix.O_CLOEXEC
}

// pathError describes a failed operation. Paths in the error itself are left out, because most of them are only names
// in a directory.
func pathError(operation string, location Location, err error) error {
	if number, ok := errors.AsType[unix.Errno](err); ok {
		err = number
	}
	if err == unix.ENXIO { // The file is a socket, or a named pipe that nobody uses.
		err = errNotRegular
	}
	return &fs.PathError{Op: operation, Path: location.String(), Err: err}
}

// entry is a name in a directory, which may not exist. The directory remains the same if somebody moves it.
type entry struct {
	Location
	directory *os.File // opened with O_PATH
	name      string
}

// entry opens the directory that contains the file. The file itself can be a symbolic link.
func (l Location) entry() (*entry, error) {
	path := strings.TrimRight(l.Path, "/")
	split := strings.LastIndexByte(path, '/') + 1
	name := path[split:]
	if !isName(name) {
		return nil, fmt.Errorf("%s: the path does not end with the name of a file", l)
	}
	parent := Location{Root: l.Root, Path: path[:split], Access: l.Access}
	if parent.Path == "" {
		parent.Path = "."
	}
	directory, err := parent.OpenDirectory()
	if err != nil {
		return nil, err
	}
	return &entry{Location: l, directory: directory, name: name}, nil
}

func isName(name string) bool { return name != "" && name != "." && name != ".." }

func (e *entry) close() error { return e.directory.Close() }

// info returns information about the file, or about the link if it is one.
func (e *entry) info() (fs.FileInfo, error) {
	file, err := find(e.Location, func() (*os.File, error) { return openAt(e.directory, e.name, unix.O_PATH) })
	if err != nil {
		return nil, pathError("open", e.Location, err)
	}
	defer file.Close()
	return file.Stat()
}

// openRoot returns the directory of the entry in the form that provides operations on whole directory trees.
func (e *entry) openRoot() (*os.Root, error) {
	root, err := find(e.Location, func() (*os.Root, error) { return os.OpenRoot(sysutil.DescriptorPath(e.directory)) })
	if err != nil {
		return nil, pathError("open the directory of", e.Location, err)
	}
	return root, nil
}

// inDirectory returns the location of a file with the same name as the source, if the location is that of an existing
// directory. Otherwise, it returns the location itself.
func (l Location) inDirectory(source Location) (_ Location, changed bool, err error) {
	file, err := l.open(unix.O_PATH, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return l, false, nil
	}
	if err != nil {
		return l, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return l, false, err
	}
	if !info.IsDir() {
		return l, false, nil
	}
	name := strings.TrimRight(source.Path, "/")
	name = name[strings.LastIndexByte(name, '/')+1:]
	if !isName(name) {
		return l, false, fmt.Errorf("%s is a directory, but the path of the source does not contain a name for the new file", l)
	}
	l.Path = strings.TrimRight(l.Path, "/") + "/" + name
	return l, true, nil
}
