package transfer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// Move moves a file or a directory. If the destination is an existing directory, the file keeps its name in it.
// Otherwise, an existing file is replaced.
//
// Symbolic links are moved themselves. The source is only deleted after everything has been copied, and the destination
// does not exist before. The user who runs pallium becomes the owner of the copies, which do not get the bits that
// change the user of a program.
func Move(ctx context.Context, source, destination Location) error {
	from, err := source.entry()
	if err != nil {
		return err
	}
	defer from.close()
	info, err := from.info()
	if err != nil {
		return err
	}
	destination, inDirectory, err := destination.inDirectory(source)
	if err != nil {
		return err
	}
	to, err := destination.entry()
	if err != nil {
		return err
	}
	defer to.close()
	existing, err := to.info()
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case os.SameFile(info, existing):
		return sameFileError(source, destination)
	case inDirectory:
		return fmt.Errorf("%s already exists", destination)
	}
	switch err := unix.Renameat(int(from.directory.Fd()), from.name, int(to.directory.Fd()), to.name); err {
	case nil:
		return nil
	case unix.EXDEV: // This is always the case between a sandbox and the host, even if both see the same files.
		return moveCopy(ctx, from, info, to)
	case unix.EINVAL:
		return intoItselfError(source)
	default:
		return &os.LinkError{Op: "move", Old: source.String(), New: destination.String(), Err: err}
	}
}

// moveCopy moves a file to another file system. The information about the source keeps it from deleting another file.
func moveCopy(ctx context.Context, from *entry, info fs.FileInfo, to *entry) error {
	target, err := to.openRoot()
	if err != nil {
		return err
	}
	defer target.Close()
	// The copy gets the right name when it is complete. This also replaces an existing file in a single step.
	temporary := ".pallium-" + rand.Text()
	t := &tree{ctx: ctx, source: from.Location, destination: to.Location}
	err = t.copyEntry(from.directory, from.name, "", nil, target, temporary)
	if err == nil {
		if err = target.Rename(temporary, to.name); err != nil {
			err = pathError("create", to.Location, err)
		}
	}
	if err != nil {
		return errors.Join(err, target.RemoveAll(temporary))
	}
	if err := removeSource(from, info); err != nil {
		return fmt.Errorf("%s has been copied, but the original cannot be deleted: %w", from, err)
	}
	return nil
}

func removeSource(from *entry, info fs.FileInfo) error {
	current, err := from.info()
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) {
		return errors.New("it has been replaced in the meantime")
	}
	parent, err := from.openRoot()
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.RemoveAll(from.name)
}
