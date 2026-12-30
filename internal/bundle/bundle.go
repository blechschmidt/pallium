// Package bundle contains the external programs that are part of a release of pallium. Users do not have to install them.
//
// Only an executable that the package dist has built with [Tag] contains any. They cannot run from there, because they have to
// be files. The first session that needs a program unpacks it into a directory for caches, where it stays for the following ones.
package bundle

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// Tag is the build tag with which the programs become part of pallium. The file [ArchiveName] has to be in this directory then.
	Tag = "pallium_bundle"
	// ArchiveName is the name of the file with the result of [Write].
	ArchiveName = "programs.zip"

	// lockName is a file in the cache. Whoever unpacks or deletes programs has an exclusive lock on it.
	lockName = ".lock"
	// temporaryPrefix is the beginning of the names of directories that are not complete yet.
	temporaryPrefix = ".incomplete-"
	// mode is that of all files and directories. As root, pallium starts Tor as another user, who needs access to them.
	mode = 0o755
)

// Program is a program that is part of pallium.
type Program struct {
	name  string
	files []*zip.File
}

// Find returns the program with the given name. It returns nil if the program is not part of pallium, or if it cannot run on this
// system. Tor, for example, needs the C library of GNU, so it cannot run on Alpine Linux, which has a package for it.
func Find(name string) *Program { return find(archive, name) }

func find(archive, name string) *Program {
	if archive == "" {
		return nil
	}
	reader, err := zip.NewReader(strings.NewReader(archive), int64(len(archive)))
	if err != nil {
		panic(err) // The archive is part of the executable.
	}
	program := &Program{name: name}
	for _, file := range reader.File {
		if !strings.HasPrefix(file.Name, name+"/") {
			continue
		}
		if interpreter := file.Comment; interpreter != "" { // See Write.
			if _, err := os.Stat(interpreter); err != nil {
				return nil
			}
		}
		program.files = append(program.files, file)
	}
	if program.files == nil {
		return nil
	}
	return program
}

// Directory returns the directory in the given cache that contains the program as soon as [Program.Unpack] has been called. Other
// versions of the program have other directories.
func (p *Program) Directory(cache string) string {
	hash := sha256.New()
	for _, file := range p.files {
		fmt.Fprintf(hash, "%q %d %08x\n", file.Name, file.UncompressedSize64, file.CRC32)
	}
	return filepath.Join(cache, p.name+"-"+hex.EncodeToString(hash.Sum(nil)[:8]))
}

// Unpacked is a program that can be started.
type Unpacked struct {
	// Path is that of the program. Its further files, such as libraries, are in the same directory.
	Path string

	directory *os.File
}

// Close says that the program is not needed any more. From now on, another version of pallium can delete it.
func (u *Unpacked) Close() error { return u.directory.Close() }

// Unpack unpacks the program, unless this has already happened. The cache is an existing directory to which only the current user
// can write. The function announce is called if this takes some time.
func (p *Program) Unpack(ctx context.Context, cache string, announce func(directory string)) (*Unpacked, error) {
	unpacked, err := p.unpack(ctx, cache, announce)
	if err != nil {
		return nil, fmt.Errorf("cannot use the program %q that is part of pallium: %w", p.name, err)
	}
	return unpacked, nil
}

func (p *Program) unpack(ctx context.Context, cache string, announce func(directory string)) (_ *Unpacked, err error) {
	var system unix.Statfs_t
	if err := unix.Statfs(cache, &system); err != nil {
		return nil, &fs.PathError{Op: "statfs", Path: cache, Err: err}
	}
	if system.Flags&unix.ST_NOEXEC != 0 {
		return nil, fmt.Errorf("programs cannot run in %s, because its file system has the mount option noexec. Use the variable "+
			"XDG_CACHE_HOME to choose another directory, or set the path of an installed %q in the global configuration", cache, p.name)
	}
	lock, err := sysutil.OpenLocked(ctx, filepath.Join(cache, lockName))
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	directory := p.Directory(cache)
	if !p.isIn(directory) {
		announce(directory)
		if err := p.create(cache, directory); err != nil {
			return nil, err
		}
	}
	guard, err := os.Open(directory)
	if err != nil {
		return nil, err
	}
	// As long as this lock exists, no other version deletes the directory. Any user can lock a directory of root, but this only means
	// that nobody deletes it.
	if _, err := sysutil.TryLockShared(guard); err != nil {
		guard.Close()
		return nil, err
	}
	return &Unpacked{Path: filepath.Join(directory, p.name), directory: guard}, nil
}

// isIn says whether a directory contains all files. They only get there when they are complete, but the user or a program that
// cleans up can delete some of them later.
func (p *Program) isIn(directory string) bool {
	for _, file := range p.files {
		info, err := os.Lstat(p.target(directory, file))
		if err != nil || info.Mode() != mode || info.Size() != int64(file.UncompressedSize64) {
			return false
		}
	}
	return true
}

// target returns the path of a file in a directory.
func (p *Program) target(directory string, file *zip.File) string {
	return filepath.Join(directory, strings.TrimPrefix(file.Name, p.name+"/"))
}

// create unpacks the program into a new directory and deletes what is not needed any more. The caller has the lock.
func (p *Program) create(cache, directory string) error {
	if err := deleteOthers(cache, p.name); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(cache, temporaryPrefix)
	if err != nil {
		return err
	}
	defer os.RemoveAll(temporary) // fails if it has got its final name
	for _, file := range p.files {
		if err := unpackFile(file, p.target(temporary, file)); err != nil {
			return err
		}
	}
	// The umask can remove permissions.
	if err := filepath.WalkDir(temporary, func(path string, _ fs.DirEntry, err error) error {
		return errors.Join(err, os.Chmod(path, mode))
	}); err != nil {
		return err
	}
	if err := os.RemoveAll(directory); err != nil { // It is incomplete.
		return err
	}
	return os.Rename(temporary, directory)
}

// unpackFile creates a file. It is on the disk when the function returns. Otherwise, it could be empty after a power failure.
func unpackFile(file *zip.File, path string) error {
	content, err := file.Open()
	if err != nil {
		return err
	}
	defer content.Close()
	if err := os.MkdirAll(filepath.Dir(path), mode); err != nil {
		return err
	}
	target, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(target, content)
	return errors.Join(err, target.Sync(), target.Close())
}

// deleteOthers deletes the other versions of a program that no session uses, and what is left of processes that were killed. The
// caller has the lock.
func deleteOthers(cache, name string) error {
	entries, err := os.ReadDir(cache)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(cache, entry.Name())
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), name+"-") && !strings.HasPrefix(entry.Name(), temporaryPrefix) {
			continue
		}
		directory, err := os.Open(path)
		if err != nil {
			return err
		}
		unused, err := sysutil.TryLock(directory)
		if err == nil && unused {
			err = os.RemoveAll(path)
		}
		if err := errors.Join(err, directory.Close()); err != nil {
			return err
		}
	}
	return nil
}
