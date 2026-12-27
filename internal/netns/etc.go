package netns

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// etcDirectory gets an overlay in each set of namespaces.
	etcDirectory = "/etc"
	// upperName and workName are the directories in which the kernel stores the changes to an overlay.
	upperName = "upper"
	workName  = "work"
)

// etc is the version of /etc that belongs to a set of namespaces.
type etc struct {
	directory *os.File // is always accessible, in contrast to the path, which other mounts can cover
	// pinned contains the paths of files that are the source or the target of a mount. A new file in place of one of them would
	// not appear where the old one is mounted, and the kernel does not permit it if something is mounted on the old one.
	pinned map[string]bool
}

// newEtc creates an overlay on /etc, unless the path of the directory for the changes is empty.
func newEtc(directory string, userNamespace bool) (*etc, error) {
	e := &etc{pinned: make(map[string]bool)}
	if directory == "" {
		return e, nil
	}
	err := mountEtc(directory, userNamespace)
	if err == nil {
		e.directory, err = openPath(etcDirectory)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot create an overlay for %s, which requires Linux 5.11 or later without root privileges: %w",
			etcDirectory, err)
	}
	return e, nil
}

// addMounts has to be called for all mounts after they have been carried out.
func (e *etc) addMounts(mounts []Mount) {
	for _, m := range mounts {
		e.pinned[filepath.Clean(m.Target)] = true
		if m.isBind() && !m.Original {
			e.pinned[filepath.Clean(m.Source)] = true
		}
	}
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

// replace replaces files. Where a mount covers one of them, programs do not see the new version either.
func (e *etc) replace(files map[string]File) error {
	if err := validateFiles(files); err != nil {
		return err
	}
	for _, path := range slices.Sorted(maps.Keys(files)) {
		if err := e.replaceFile(path, files[path]); err != nil {
			return fmt.Errorf("cannot replace %s: %w", path, err)
		}
	}
	return nil
}

func (e *etc) replaceFile(path string, version File) error {
	name := sysutil.DescriptorPath(e.directory) + strings.TrimPrefix(path, etcDirectory)
	if e.pinned[path] && rewrite(name, version) == nil {
		return nil
	}
	// Programs see either the old or the new version. A symbolic link is not followed, because it could lead to a file of the
	// host.
	if err := os.MkdirAll(filepath.Dir(name), createdMode); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(name), ".pallium-*")
	if err != nil {
		return err
	}
	_, err = file.Write(version.Content) // Until now, only the owner has access.
	err = errors.Join(err, file.Chmod(version.Mode), file.Close())
	if err == nil {
		err = os.Rename(file.Name(), name)
	}
	if err != nil {
		return errors.Join(err, os.Remove(file.Name()))
	}
	return nil
}

// rewrite changes the content of an existing file. It fails if a program with root privileges has replaced the file by something
// else.
func rewrite(path string, version File) error {
	file, err := os.OpenFile(path, os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	// A program can read the file before it gets its new size. Because of the line breaks, it does not see the rest of the old
	// content then.
	content, size := slices.Clip(version.Content), int64(len(version.Content))
	if rest := min(info.Size()-size, maxFile); rest > 0 {
		content = append(content, bytes.Repeat([]byte("\n"), int(rest))...)
	}
	_, err = file.WriteAt(content, 0)
	return errors.Join(err, file.Truncate(size), file.Chmod(version.Mode))
}
