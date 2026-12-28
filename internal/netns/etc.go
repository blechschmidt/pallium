package netns

import (
	"bytes"
	"crypto/rand"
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
	err := mountOverlay(etcDirectory, etcDirectory, directory, userNamespace)
	if err == nil {
		e.directory, err = openPath(etcDirectory)
	}
	if err != nil {
		return nil, explainOverlay(etcDirectory, err)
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

// replaceFile replaces a file. No symbolic link in the path can lead out of the overlay, because the files there belong to the host.
func (e *etc) replaceFile(path string, version File) error {
	overlay, err := os.OpenRoot(sysutil.DescriptorPath(e.directory))
	if err != nil {
		return err
	}
	defer overlay.Close()
	name := strings.TrimPrefix(path, etcDirectory+"/")
	if e.pinned[path] && rewrite(overlay, name, version) == nil {
		return nil
	}
	// Programs see either the old or the new version.
	directory := filepath.Dir(name)
	if err := overlay.MkdirAll(directory, createdMode); err != nil {
		return err
	}
	temporary := filepath.Join(directory, ".pallium-"+rand.Text())
	file, err := overlay.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(version.Content) // Until now, only the owner has access.
	err = errors.Join(err, file.Chmod(version.Mode), file.Close())
	if err == nil {
		err = overlay.Rename(temporary, name)
	}
	if err != nil {
		return errors.Join(err, overlay.Remove(temporary))
	}
	return nil
}

// rewrite changes the content of an existing file. It fails if a program with root privileges has replaced the file by something
// else.
func rewrite(overlay *os.Root, name string, version File) error {
	file, err := overlay.OpenFile(name, os.O_WRONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", name)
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
