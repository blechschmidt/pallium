package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// maxGuarded limits how many files a guard keeps open. The current process needs further ones.
const maxGuarded = 1000

// deletedSuffix is what the kernel appends to the path of an open file if the name does not exist any more.
const deletedSuffix = " (deleted)"

// guard finds out whether excluded files have got another name.
//
// Programs cannot rename such a file, because it is the place of a mount. However, this only applies in the mount namespace of
// the sandbox. In a namespace of its own, a program can remove all mounts and then rename files in a directory that it has
// opened before. The content of the file remains hidden, but the next session would make it available under its new name.
type guard struct{ files []guardedFile }

type guardedFile struct {
	*os.File // opened with O_PATH
	// path is the one of the profile, and place the one that the kernel reported at the beginning.
	path, place string
}

// newGuard opens files. It leaves out those to which the current process has no access.
func newGuard(paths []string) *guard {
	g := new(guard)
	for _, path := range paths[:min(len(paths), maxGuarded)] {
		file, err := os.OpenFile(path, unix.O_PATH|unix.O_NOFOLLOW, 0)
		if err != nil {
			continue
		}
		place, err := os.Readlink(sysutil.DescriptorPath(file))
		if err != nil {
			file.Close()
			continue
		}
		g.files = append(g.files, guardedFile{file, path, place})
	}
	return g
}

// close closes the files and returns a warning for each one that has got another name. If a file has been deleted or replaced,
// there is none, because nothing remains that could become accessible.
func (g *guard) close() []string {
	var warnings []string
	for _, file := range g.files {
		if place := file.newPlace(); place != "" {
			warnings = append(warnings, fmt.Sprintf("%s, which the profile excludes, is now at %s. If this was not you, it was a program in "+
				"the sandbox. Move it back, because the next session does not exclude it there.", file.path, place))
		}
		file.Close()
	}
	g.files = nil
	return warnings
}

// newPlace returns the current path of the file if it is another one than at the beginning.
func (f guardedFile) newPlace() string {
	place, err := os.Readlink(sysutil.DescriptorPath(f.File))
	if errors.Is(err, unix.ENAMETOOLONG) { // It is possible to create such a path in several steps.
		return fmt.Sprintf("a path with more than %d bytes", unix.PathMax-1)
	}
	if err != nil || place == f.place {
		return ""
	}
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	if strings.HasSuffix(place, deletedSuffix) { // This can also be a part of the name.
		if found, err := os.Lstat(place); errors.Is(err, os.ErrNotExist) || err == nil && !os.SameFile(found, info) {
			return ""
		}
	}
	return place
}
