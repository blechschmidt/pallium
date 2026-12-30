package transfer

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// files describes a directory tree. The keys are paths, and the values are the content of regular files, or the target
// of a symbolic link after an arrow. The path of a directory ends with a slash.
type files map[string]string

const arrow = "-> "

// create creates the files in a new directory and returns its path.
func (f files) create(t *testing.T) string {
	t.Helper()
	return f.createIn(t, t.TempDir())
}

// createIn creates the files in an existing directory or a new one, and returns its path again.
func (f files) createIn(t *testing.T, directory string) string {
	t.Helper()
	for path, content := range f {
		isDirectory := strings.HasSuffix(path, "/")
		path = filepath.Join(directory, path)
		parent := filepath.Dir(path)
		if isDirectory {
			parent = path
		}
		err := os.MkdirAll(parent, 0o755)
		if target, isLink := strings.CutPrefix(content, arrow); isLink {
			err = errors.Join(err, os.Symlink(target, path))
		} else if !isDirectory {
			err = errors.Join(err, os.WriteFile(path, []byte(content), 0o644))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

// expectFiles checks the whole content of a directory.
func expectFiles(t *testing.T, directory string, want files) {
	t.Helper()
	got := files{}
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == directory {
			return err
		}
		name := strings.TrimPrefix(path, directory+"/")
		switch {
		case entry.IsDir():
			if children, err := os.ReadDir(path); err != nil || len(children) > 0 {
				return err
			}
			got[name+"/"] = ""
		case entry.Type() == fs.ModeSymlink:
			target, err := os.Readlink(path)
			got[name] = arrow + target
			return err
		case entry.Type().IsRegular():
			content, err := os.ReadFile(path)
			got[name] = string(content)
			return err
		default:
			got[name] = entry.Type().String()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Errorf("%s contains\n%q, want\n%q", directory, got, want)
	}
}

func expectError(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Errorf("error: %v, want %q", err, want)
	}
}

// inSandbox returns locations in a directory that stands for the root directory of a sandbox.
func inSandbox(t *testing.T, directory string) func(path string) Location {
	t.Helper()
	root, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	locate := func(path string) Location { return Location{Root: root, Path: path} }
	if file, err := locate("/").open(unix.O_RDONLY, 0); err == errNoOpenat2 {
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	} else {
		file.Close()
	}
	return locate
}

func onHost(path string) Location { return Location{Path: path} }

// otherFileSystem returns a new directory from which files cannot be renamed into a temporary directory.
func otherFileSystem(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("/dev/shm", "pallium-test-")
	if err != nil {
		t.Skip("there is no second file system:", err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	var here, there unix.Stat_t
	if err := errors.Join(unix.Stat(t.TempDir(), &here), unix.Stat(directory, &there)); err != nil {
		t.Fatal(err)
	}
	if here.Dev == there.Dev {
		t.Skip("the temporary directory is on the same file system")
	}
	return directory
}

func setMode(t *testing.T, path string, mode uint32) {
	t.Helper()
	if err := unix.Chmod(path, mode); err != nil { // os.Chmod uses other values for the special bits.
		t.Fatal(err)
	}
}

func expectMode(t *testing.T, path string, want uint32) {
	t.Helper()
	var info unix.Stat_t
	if err := unix.Lstat(path, &info); err != nil {
		t.Fatal(err)
	}
	if got := info.Mode & 0o7777; got != want {
		t.Errorf("%s has the mode %o, want %o", path, got, want)
	}
}

func TestResolveInRoot(t *testing.T) {
	host := files{"secret": "host", "directory/file": "host", "sandbox/": ""}.create(t)
	sandbox := filepath.Join(host, "sandbox")
	files{
		"file": "sandbox", "directory/file": "sandbox",
		"absolute": arrow + "/file", "up": arrow + "../../../../file", "chain": arrow + "links/next", "links/next": arrow + "../absolute",
		"parent": arrow + "..", "root": arrow + "/", "outside": arrow + host, "secret-absolute": arrow + host + "/secret",
		"secret-relative": arrow + "../secret", "loop": arrow + "loop", "new": arrow + "/created",
	}.createIn(t, sandbox)
	locate := inSandbox(t, sandbox)
	for _, test := range []struct{ path, content, err string }{
		{path: "/file", content: "sandbox"},
		{path: "file", content: "sandbox"},
		{path: "../../file", content: "sandbox"},
		{path: "/directory/../../file", content: "sandbox"},
		{path: "absolute", content: "sandbox"},
		{path: "up", content: "sandbox"},
		{path: "chain", content: "sandbox"},
		{path: "parent/directory/file", content: "sandbox"},
		{path: "root/root/file", content: "sandbox"},
		{path: "/secret", err: "no such file"},
		{path: "../secret", err: "no such file"},
		{path: "parent/secret", err: "no such file"},
		{path: "outside/secret", err: "no such file"},
		{path: "secret-absolute", err: "no such file"},
		{path: "secret-relative", err: "no such file"},
		{path: host + "/secret", err: "no such file"},
		{path: "loop", err: "too many levels of symbolic links"},
	} {
		target := filepath.Join(t.TempDir(), "copy")
		expectError(t, Copy(t.Context(), locate(test.path), onHost(target), false), test.err)
		if content, _ := os.ReadFile(target); string(content) != test.content {
			t.Errorf("the copy of %s contains %q, want %q", test.path, content, test.content)
		}
	}

	// The same applies to destinations.
	for _, path := range []string{"new", "outside", "parent", "secret-relative", "secret-absolute"} {
		Copy(t.Context(), onHost("/proc/self/comm"), locate(path), false)
		Move(t.Context(), locate("file"), locate(path+"/moved"))
	}
	if err := os.RemoveAll(sandbox); err != nil {
		t.Fatal(err)
	}
	expectFiles(t, host, files{"secret": "host", "directory/file": "host"})

	// The links in /proc of a process do not lead to a path, but directly to a file.
	_, err := inSandbox(t, "/")("/proc/self/exe").open(unix.O_RDONLY, 0)
	expectError(t, err, "too many levels of symbolic links")
}

func TestCopyFile(t *testing.T) {
	for _, test := range []struct {
		name, source, destination string
		content                   string // of the file "copy"
		err                       string
	}{
		{name: "new file", source: "file", destination: "copy", content: "content"},
		{name: "existing file", source: "file", destination: "long", content: ""},
		{name: "link to file", source: "link", destination: "copy", content: "content"},
		{name: "into directory", source: "file", destination: "directory", content: ""},
		{name: "slash after file", source: "file/", destination: "copy", err: "file/: not a directory"},
		{name: "missing", source: "missing", destination: "copy", err: "missing: no such file"},
		{name: "missing directory", source: "file", destination: "missing/copy", err: "missing/copy: no such file"},
		{name: "directory", source: "directory", destination: "copy", err: "directory is a directory"},
		{name: "same file", source: "file", destination: ".", err: "are the same file"},
		{name: "same file through link", source: "link", destination: "file", err: "are the same file"},
		{name: "directory in the way", source: "file", destination: "taken", err: "taken/file: is a directory"},
		{name: "empty path", source: "", destination: "copy", err: "no such file"},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := files{"file": "content", "long": "longer content", "link": arrow + "file", "directory/": "", "taken/file/": ""}
			directory := original.create(t)
			t.Chdir(directory)
			expectError(t, Copy(t.Context(), onHost(test.source), onHost(test.destination), false), test.err)
			want := maps.Clone(original)
			switch {
			case test.err != "":
			case test.content != "":
				want["copy"] = test.content
			case test.destination == "directory":
				delete(want, "directory/")
				want["directory/file"] = "content"
			default:
				want[test.destination] = "content"
			}
			expectFiles(t, directory, want)
		})
	}

	t.Run("permissions", func(t *testing.T) {
		directory := files{"program": "", "private": "", "read-only": "", "existing": ""}.create(t)
		t.Chdir(directory)
		setMode(t, "program", 0o775)
		setMode(t, "private", 0o600)
		setMode(t, "read-only", 0o444)
		setMode(t, "existing", 0o640)
		for source, mode := range map[string]uint32{"program": 0o775, "private": 0o600, "read-only": 0o444} {
			expectError(t, Copy(t.Context(), onHost(source), onHost(source+".copy"), false), "")
			expectMode(t, source+".copy", mode&^umask(t))
		}
		expectError(t, Copy(t.Context(), onHost("program"), onHost("existing"), false), "")
		expectMode(t, "existing", 0o640)
	})

	t.Run("special files", func(t *testing.T) {
		directory := t.TempDir()
		t.Chdir(directory)
		if err := unix.Mkfifo("pipe", 0o600); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("unix", "socket")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		locate := inSandbox(t, directory)
		for _, name := range []string{"pipe", "socket"} {
			// Nobody uses the other end, so waiting for it would block the test.
			expectError(t, Copy(t.Context(), locate(name), onHost("copy"), false), name+" in the sandbox: not a regular file")
			expectError(t, Copy(t.Context(), onHost("/proc/self/comm"), locate(name), false), name+" in the sandbox: not a regular file")
		}
		// Somebody can also be waiting at the other end.
		pipe, err := os.OpenFile("pipe", os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer pipe.Close()
		expectError(t, Copy(t.Context(), onHost("/proc/self/comm"), locate("pipe"), false), "pipe in the sandbox: not a regular file")
		// On the host, the user decides.
		if err := Copy(t.Context(), onHost("/proc/self/comm"), onHost("/dev/null"), false); err != nil {
			t.Error(err)
		}
	})

	t.Run("setting of the kernel", func(t *testing.T) {
		directory := files{"name": "renamed"}.create(t)
		err := Copy(t.Context(), onHost(directory+"/name"), inSandbox(t, "/proc/self")("/comm"), false)
		expectError(t, err, "open /comm in the sandbox: this is not a file, but a setting of the kernel")
		expectError(t, Copy(t.Context(), onHost(directory+"/name"), onHost("/proc/self/comm"), false), "")
	})

	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		directory := t.TempDir()
		if err := Copy(ctx, onHost("/dev/zero"), onHost(directory+"/copy"), false); !errors.Is(err, context.Canceled) {
			t.Errorf("error: %v, want %v", err, context.Canceled)
		}
	})
}

func umask(t *testing.T) uint32 {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0o777); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return 0o777 &^ uint32(info.Mode().Perm())
}

func TestCopyDirectory(t *testing.T) {
	directory := files{
		"tree/file": "content", "tree/a/b/c": "deep", "tree/empty/": "", "tree/link": arrow + "../other", "tree/a/up": arrow + "../file",
		"other/file": "linked",
	}.create(t)
	t.Chdir(directory)
	copied := files{"file": "content", "a/b/c": "deep", "a/up": "content", "empty/": "", "link/file": "linked"}

	t.Run("new directory", func(t *testing.T) {
		target := t.TempDir()
		expectError(t, Copy(t.Context(), onHost("tree"), onHost(target+"/copy/"), true), "")
		expectFiles(t, target+"/copy", copied)
	})
	t.Run("into directory", func(t *testing.T) {
		target := t.TempDir()
		expectError(t, Copy(t.Context(), onHost("tree/"), onHost(target), true), "")
		expectFiles(t, target+"/tree", copied)
		expectError(t, Copy(t.Context(), onHost("tree"), onHost(target), true), target+"/tree: file exists")
		expectError(t, Copy(t.Context(), onHost("."), onHost(target), true), "does not contain a name")
	})
	t.Run("single file", func(t *testing.T) {
		target := t.TempDir()
		expectError(t, Copy(t.Context(), onHost("tree/file"), onHost(target+"/copy"), true), "")
		expectFiles(t, target, files{"copy": "content"})
	})
	t.Run("from sandbox", func(t *testing.T) {
		target := t.TempDir()
		// In the sandbox, there is no other directory.
		err := Copy(t.Context(), inSandbox(t, "tree")("/"), onHost(target+"/copy"), true)
		expectError(t, err, "open /link in the sandbox: no such file or directory")
		expectFiles(t, target+"/copy", files{"file": "content", "a/b/c": "deep", "a/up": "content", "empty/": ""})
	})

	t.Run("attributes", func(t *testing.T) {
		directory := files{"tree/directory/file": "", "tree/private": ""}.create(t)
		t.Chdir(directory)
		paths := map[string]uint32{"tree/directory/file": 0o1755, "tree/private": 0o600, "tree/directory": 0o555, "tree": 0o1777}
		t.Cleanup(func() {
			for _, name := range []string{"tree", "copy"} {
				os.Chmod(filepath.Join(directory, name, "directory"), 0o700)
			}
		})
		for _, path := range []string{"tree/directory/file", "tree/private", "tree/directory", "tree"} {
			setMode(t, path, paths[path])
			modified := time.Unix(1_000_000_000+int64(len(path)), 123456789)
			if err := os.Chtimes(path, time.Time{}, modified); err != nil {
				t.Fatal(err)
			}
		}
		expectError(t, Copy(t.Context(), onHost("tree"), onHost("copy"), true), "")
		for path, mode := range paths {
			target := "copy" + strings.TrimPrefix(path, "tree")
			expectMode(t, target, mode&0o777&^umask(t))
			info, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			if want := time.Unix(1_000_000_000+int64(len(path)), 123456789); !info.ModTime().Equal(want) {
				t.Errorf("%s has been modified at %v, want %v", target, info.ModTime(), want)
			}
		}
	})

	t.Run("errors", func(t *testing.T) {
		directory := files{
			"tree/a": "a", "tree/dangling": arrow + "missing", "tree/loop/up": arrow + "..", "tree/z": "z", "tree/secret": "",
		}.create(t)
		t.Chdir(directory)
		if err := unix.Mkfifo("tree/pipe", 0o600); err != nil {
			t.Fatal(err)
		}
		want := []string{
			"open tree/dangling: no such file or directory",
			"tree/loop/up: the link leads to a directory that contains it",
			"copy tree/pipe: not a regular file",
		}
		copied := files{"a": "a", "loop/": "", "z": "z", "secret": ""}
		if os.Getuid() != 0 {
			setMode(t, "tree/secret", 0)
			want = append(want, "open tree/secret: permission denied")
			delete(copied, "secret")
		}
		err := Copy(t.Context(), onHost("tree"), onHost("copy"), true)
		expectError(t, err, strings.Join(want, "\n"))
		expectFiles(t, directory+"/copy", copied)
	})

	t.Run("deep", func(t *testing.T) {
		directory := files{"tree/": "", "copy/": ""}.create(t)
		name := strings.Repeat("a", 99)
		// descend enters a directory with this name again and again, and returns how often this was possible.
		descend := func(directory string, enter func(*os.Root) error) (depth int) {
			current, err := os.OpenRoot(directory)
			for ; err == nil; depth++ {
				var next *os.Root
				if err = enter(current); err == nil {
					next, err = current.OpenRoot(name)
				}
				current.Close()
				current = next
			}
			return depth - 1
		}
		created := 0
		descend(directory+"/tree", func(root *os.Root) error {
			if created++; created > 50 {
				return errors.New("this is enough")
			}
			return root.Mkdir(name, 0o700)
		})
		expectError(t, Copy(t.Context(), onHost(directory+"/tree"), onHost(directory+"/copy"), true), "/"+name+": file name too long")
		if depth := descend(directory+"/copy/tree", func(*os.Root) error { return nil }); depth != unix.PathMax/100 {
			t.Errorf("the copy contains %d directories, want %d", depth, unix.PathMax/100)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		directory := files{"tree/a/": "", "tree/b/": ""}.create(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := Copy(ctx, onHost(directory+"/tree"), onHost(directory+"/copy"), true); !errors.Is(err, context.Canceled) {
			t.Errorf("error: %v, want %v", err, context.Canceled)
		}
		expectFiles(t, directory, files{"tree/a/": "", "tree/b/": "", "copy/": ""})
	})

	t.Run("into itself", func(t *testing.T) {
		directory := files{"tree/a": "a", "tree/b/c": "c"}.create(t)
		t.Chdir(directory)
		expectError(t, Copy(t.Context(), onHost("tree"), onHost("tree/b/copy"), true), "tree/b/copy: a directory cannot be copied or moved into itself")
		expectFiles(t, directory, files{"tree/a": "a", "tree/b/c": "c", "tree/b/copy/a": "a", "tree/b/copy/b/c": "c"})
		expectError(t, Copy(t.Context(), onHost("tree/b"), onHost("tree/b/copy2"), true), "tree/b/copy2: a directory cannot be copied")
	})
}

func TestCopyContent(t *testing.T) {
	directory := files{
		"skeleton/.profile": "profile", "skeleton/a/b": "deep", "skeleton/linked": arrow + "../other/file",
		"skeleton/broken": arrow + "Downloads/missing", "skeleton/a/absolute": arrow + "/does/not/exist", "other/file": "other",
		"new/": "", "file": "",
	}.create(t)
	t.Chdir(directory)
	copied := files{
		".profile": "profile", "a/b": "deep", "linked": "other", "broken": arrow + "Downloads/missing",
		"a/absolute": arrow + "/does/not/exist",
	}
	setMode(t, "skeleton", 0o755)
	setMode(t, "skeleton/a", 0o700)
	setMode(t, "skeleton/a/b", 0o1755)
	setMode(t, "new", 0o710)
	copyTo := func(t *testing.T, source string, destination Location) error {
		t.Helper()
		target, err := destination.OpenDirectory()
		if err != nil {
			t.Fatal(err)
		}
		defer target.Close()
		return CopyContent(t.Context(), onHost(source), target, false)
	}

	t.Run("success", func(t *testing.T) {
		expectError(t, copyTo(t, "skeleton", onHost("new")), "")
		expectFiles(t, "new", copied)
		expectMode(t, "new", 0o710) // The directory itself does not change.
		expectMode(t, "new/a", 0o700)
		expectMode(t, "new/a/b", 0o755&^umask(t))
	})
	t.Run("sandbox", func(t *testing.T) {
		target := files{"home/": ""}.create(t)
		expectError(t, copyTo(t, "skeleton", inSandbox(t, target)("/home")), "")
		expectFiles(t, target+"/home", copied)
	})
	t.Run("existing files", func(t *testing.T) {
		existing := files{".profile": "mine", "a/c": "new", "a/absolute": arrow + "b", "linked/file": "", "broken": "whole"}
		target := existing.create(t)
		expectError(t, copyTo(t, "skeleton", onHost(target)), "")
		want := maps.Clone(existing)
		want["a/b"] = "deep"
		expectFiles(t, target, want)
	})
	t.Run("existing file system", func(t *testing.T) { // It has been mounted there on purpose.
		target := files{"a/": ""}.create(t)
		if err := unix.Mount("pallium", target+"/a", "tmpfs", 0, ""); err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { unix.Unmount(target+"/a", unix.MNT_DETACH) })
		expectError(t, copyTo(t, "skeleton", onHost(target)), "")
		want := maps.Clone(copied)
		maps.DeleteFunc(want, func(path, _ string) bool { return strings.HasPrefix(path, "a/") })
		want["a/"] = ""
		expectFiles(t, target, want)
	})
	t.Run("errors", func(t *testing.T) {
		expectError(t, copyTo(t, "missing", onHost("new")), "open missing: no such file or directory")
		expectError(t, copyTo(t, "file", onHost("new")), "open file: not a directory")
		expectError(t, copyTo(t, ".", onHost("new")), "new: a directory cannot be copied")
	})
	t.Run("unreadable files", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can read all files")
		}
		source := files{"a": "a", "secret": "", "directory/b": "b", "locked/c": "", "link": arrow + "locked/c"}.create(t)
		setMode(t, source+"/secret", 0)
		setMode(t, source+"/locked", 0)
		t.Cleanup(func() { setMode(t, source+"/locked", 0o700) })
		for _, skip := range []bool{true, false} {
			copied := t.TempDir()
			target, err := onHost(copied).OpenDirectory()
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			err = CopyContent(t.Context(), onHost(source), target, skip)
			if skip {
				expectError(t, err, "")
			} else {
				for _, name := range []string{"secret", "locked", "link"} {
					expectError(t, err, "open "+source+"/"+name+": permission denied")
				}
			}
			expectFiles(t, copied, files{"a": "a", "directory/b": "b"})
		}
	})
}

func TestMove(t *testing.T) {
	original := files{"source/file": "content", "source/tree/a/b": "b", "source/tree/link": arrow + "/elsewhere", "source/link": arrow + "missing"}
	target := files{"existing": "old", "directory/taken": "old", "taken/tree/": ""}
	for _, test := range []struct {
		name, source, destination string
		moved                     files // new files in the target
		replaced, err             string
	}{
		{name: "file", source: "file", destination: "new", moved: files{"new": "content"}},
		{name: "replace", source: "file", destination: "existing", moved: files{"existing": "content"}},
		{name: "into directory", source: "file", destination: "directory", moved: files{"directory/file": "content"}},
		{name: "directory", source: "tree", destination: "new/", moved: files{"new/a/b": "b", "new/link": arrow + "/elsewhere"}},
		{name: "directory into directory", source: "tree/", destination: "directory/", moved: files{
			"directory/tree/a/b": "b", "directory/tree/link": arrow + "/elsewhere",
		}},
		{name: "link", source: "link", destination: "new", moved: files{"new": arrow + "missing"}},
		{name: "exists in directory", source: "tree", destination: "taken", err: "taken/tree already exists"},
		{name: "directory onto file", source: "tree", destination: "existing", err: "not a directory"},
		{name: "missing", source: "missing", destination: "new", err: "source/missing: no such file"},
		{name: "missing directory", source: "file", destination: "missing/new", err: "missing/: no such file"},
		{name: "parent", source: "tree/..", destination: "new", err: "does not end with the name of a file"},
		{name: "current directory", source: "./", destination: "new", err: "does not end with the name of a file"},
	} {
		check := func(t *testing.T, sourceDirectory, targetDirectory string) {
			original.createIn(t, sourceDirectory)
			target.createIn(t, targetDirectory)
			source := filepath.Join(sourceDirectory, "source") + "/" + test.source
			expectError(t, Move(t.Context(), onHost(source), onHost(targetDirectory+"/"+test.destination)), test.err)
			remaining, result := maps.Clone(original), maps.Clone(target)
			if test.err == "" {
				name := "source/" + strings.TrimSuffix(test.source, "/")
				maps.DeleteFunc(remaining, func(path, _ string) bool { return path == name || strings.HasPrefix(path, name+"/") })
				maps.Copy(result, test.moved)
			}
			expectFiles(t, sourceDirectory, remaining)
			expectFiles(t, targetDirectory, result)
		}
		t.Run(test.name, func(t *testing.T) {
			t.Run("rename", func(t *testing.T) { check(t, t.TempDir(), t.TempDir()) })
			t.Run("copy", func(t *testing.T) { check(t, otherFileSystem(t), t.TempDir()) })
		})
	}

	t.Run("same file", func(t *testing.T) {
		directory := files{"file": "content", "tree/": ""}.create(t)
		if err := os.Link(directory+"/file", directory+"/other"); err != nil {
			t.Fatal(err)
		}
		expectError(t, Move(t.Context(), onHost(directory+"/file"), onHost(directory+"/file")), "are the same file")
		expectError(t, Move(t.Context(), onHost(directory+"/file"), onHost(directory+"/other")), "are the same file")
		expectError(t, Move(t.Context(), onHost(directory+"/tree"), onHost(directory+"/tree")), "cannot be copied or moved into itself")
		expectFiles(t, directory, files{"file": "content", "other": "content", "tree/": ""})
	})

	t.Run("attributes", func(t *testing.T) {
		directory := files{"file": ""}.createIn(t, otherFileSystem(t))
		setMode(t, directory+"/file", 0o1666)
		modified := time.Unix(1_000_000_000, 123456789)
		if err := os.Chtimes(directory+"/file", time.Time{}, modified); err != nil {
			t.Fatal(err)
		}
		target := t.TempDir()
		expectError(t, Move(t.Context(), onHost(directory+"/file"), onHost(target)), "")
		expectMode(t, target+"/file", 0o666) // The umask is only for new files.
		if info, err := os.Stat(target + "/file"); err != nil || !info.ModTime().Equal(modified) {
			t.Errorf("the file has been modified at %v (error: %v), want %v", info.ModTime(), err, modified)
		}
	})
}

// TestAccess checks that every file is only looked up, created and deleted with the access rights for its location.
func TestAccess(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root has access to all files")
	}
	tree := files{"tree/file": "content", "tree/a/b": "deep", "tree/link": arrow + "file"}
	content := maps.Clone(tree)
	content["file"] = "content"
	// setModes changes the permissions of all directories in a tree.
	setModes := func(t *testing.T, directory string, mode uint32) {
		var paths []string
		err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.IsDir() {
				setMode(t, path, 0o700) // The function WalkDir reads the directory after that.
				paths = append(paths, path)
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
		for _, path := range slices.Backward(paths) {
			setMode(t, path, mode)
		}
	}
	// restricted creates a directory with files that is only accessible in the function Access.
	restricted := func(t *testing.T, content files) (directory string, locate func(string) Location) {
		directory = content.create(t)
		setModes(t, directory, 0)
		t.Cleanup(func() { setModes(t, directory, 0o700) })
		return directory, func(path string) Location {
			return Location{Path: filepath.Join(directory, path), Access: func(f func() error) error {
				setModes(t, directory, 0o700)
				defer setModes(t, directory, 0)
				return f()
			}}
		}
	}
	expectRestricted := func(t *testing.T, directory string, locate func(string) Location, want files) {
		t.Helper()
		expectError(t, locate("").Access(func() error { expectFiles(t, directory, want); return nil }), "")
	}
	copyTree := func(ctx context.Context, source, destination Location) error {
		return Copy(ctx, source, destination, true)
	}
	for _, test := range []struct {
		name string
		path string
		run  func(ctx context.Context, source, destination Location) error
		want files
		left files
	}{
		{"copy file", "file", copyTree, files{"file": "content"}, content},
		{"copy directory", "tree", copyTree, files{"tree/file": "content", "tree/a/b": "deep", "tree/link": "content"}, content},
		{"move file", "file", moveByCopy, files{"file": "content"}, tree},
		{"move directory", "tree", moveByCopy, tree, files{"file": "content"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory, locate := restricted(t, content)
			target := t.TempDir()
			expectError(t, test.run(t.Context(), locate(test.path), onHost(filepath.Join(target, test.path))), "")
			setModes(t, target, 0o700) // The copy has the permissions of the original.
			expectFiles(t, target, test.want)
			expectRestricted(t, directory, locate, test.left)

			directory, locate = restricted(t, nil)
			source := content.create(t)
			expectError(t, test.run(t.Context(), onHost(filepath.Join(source, test.path)), locate(test.path)), "")
			expectRestricted(t, directory, locate, test.want)
			expectFiles(t, source, test.left)
		})
	}
	t.Run("incomplete move", func(t *testing.T) {
		directory, locate := restricted(t, nil)
		source := content.create(t)
		if err := unix.Mkfifo(source+"/tree/z", 0o600); err != nil {
			t.Fatal(err)
		}
		expectError(t, moveByCopy(t.Context(), onHost(source+"/tree"), locate("new")), "tree/z: not a regular file")
		expectRestricted(t, directory, locate, files{})
	})
	t.Run("rename", func(t *testing.T) {
		directory, locate := restricted(t, files{"file": "content"})
		expectError(t, Move(t.Context(), locate("file"), locate("new")), "")
		expectRestricted(t, directory, locate, files{"new": "content"})
	})
	t.Run("failure", func(t *testing.T) {
		failure := errors.New("failure")
		denied := Location{Path: "/", Access: func(func() error) error { return failure }}
		for _, err := range []error{
			Copy(t.Context(), denied, onHost(t.TempDir()), true), Copy(t.Context(), onHost("/proc/self/comm"), denied, false),
			Move(t.Context(), denied, onHost(t.TempDir())), Move(t.Context(), onHost("/proc/self/comm"), denied),
		} {
			if err == nil {
				t.Error("the missing access is no error")
			}
		}
	})
}

// TestSetUserID checks that no copy of a program runs as the user who runs pallium.
func TestSetUserID(t *testing.T) {
	directory := files{"program": "", "tree/program": ""}.createIn(t, otherFileSystem(t))
	t.Chdir(directory)
	for _, path := range []string{"program", "tree/program"} {
		if err := unix.Chmod(path, 0o6755); err == unix.EPERM {
			t.Skip("the system does not permit such programs")
		} else if err != nil {
			t.Fatal(err)
		}
	}
	expectError(t, Copy(t.Context(), onHost("program"), onHost("copy"), false), "")
	expectMode(t, "copy", 0o755&^umask(t))
	expectError(t, Copy(t.Context(), onHost("tree"), onHost("tree-copy"), true), "")
	expectMode(t, "tree-copy/program", 0o755&^umask(t))
	target := t.TempDir()
	expectError(t, Move(t.Context(), onHost("program"), onHost(target)), "")
	expectMode(t, target+"/program", 0o755)
	expectError(t, Move(t.Context(), onHost("tree"), onHost(target)), "")
	expectMode(t, target+"/tree/program", 0o755)
}

// TestConcurrentChanges checks that a program in the sandbox cannot redirect a transfer to files outside of it by
// replacing a directory with a link at the right moment, and that it cannot delay the transfer with a named pipe.
func TestConcurrentChanges(t *testing.T) {
	const rounds = 50
	outside := files{"file": "host", "new/file": "host"}
	type locations struct {
		sandbox func(path string) Location
		host    string // the directory that contains the sandbox and the directories "source" and "outside"
	}
	for name, transfer := range map[string]func(ctx context.Context, l locations) error{
		"copy file from sandbox": func(ctx context.Context, l locations) error {
			return Copy(ctx, l.sandbox("tree/directory/file"), onHost(l.host+"/result"), false)
		},
		"copy directory from sandbox": func(ctx context.Context, l locations) error {
			return Copy(ctx, l.sandbox("tree"), onHost(l.host+"/result"), true)
		},
		"copy to existing file in sandbox": func(ctx context.Context, l locations) error {
			return Copy(ctx, onHost(l.host+"/source/file"), l.sandbox("tree/directory/file"), false)
		},
		"copy to new file in sandbox": func(ctx context.Context, l locations) error {
			return Copy(ctx, onHost(l.host+"/source/file"), l.sandbox("tree/directory/created"), false)
		},
		"copy to new directory in sandbox": func(ctx context.Context, l locations) error {
			return Copy(ctx, onHost(l.host+"/source"), l.sandbox("tree/created"), true)
		},
		"move file from sandbox": func(ctx context.Context, l locations) error {
			return moveByCopy(ctx, l.sandbox("tree/directory/file"), onHost(l.host+"/result"))
		},
		"move directory from sandbox": func(ctx context.Context, l locations) error {
			return moveByCopy(ctx, l.sandbox("tree"), onHost(l.host+"/result"))
		},
		"move file to sandbox": func(ctx context.Context, l locations) error {
			return moveByCopy(ctx, onHost(l.host+"/source/file"), l.sandbox("tree/directory/file"))
		},
		"move directory to sandbox": func(ctx context.Context, l locations) error {
			return moveByCopy(ctx, onHost(l.host+"/source"), l.sandbox("tree/created"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			succeeded, exchanged := 0, 0
			for round := range rounds {
				host := t.TempDir()
				outside.createIn(t, host+"/outside")
				// The names that do not exist outside are the first ones, because an error can end the transfer.
				files{"a": "new", "b/a": "new", "file": "new", "new/a": "new"}.createIn(t, host+"/source")
				files{"tree/directory/file": "sandbox", "tree/link": arrow + "../../outside"}.createIn(t, host+"/sandbox")
				if err := unix.Mkfifo(host+"/sandbox/tree/pipe", 0o600); err != nil {
					t.Fatal(err)
				}
				l := locations{sandbox: inSandbox(t, host+"/sandbox"), host: host}
				stop := exchangeWith(t, host+"/sandbox/tree", []string{"link", "pipe"}[round%2])
				result := make(chan error, 1)
				go func() { result <- transfer(t.Context(), l) }()
				var err error
				select {
				case err = <-result:
				case <-time.After(30 * time.Second):
					t.Fatal("the transfer waits for something")
				}
				exchanged += stop()
				if err == nil {
					succeeded++
				}
				expectFiles(t, host+"/outside", outside)
				if content := contents(t, host+"/result"); strings.Contains(content, "host") {
					t.Error("the result contains a file from outside of the sandbox")
				}
				if t.Failed() {
					t.Fatal("error of the transfer:", err)
				}
			}
			t.Logf("%d of %d transfers succeeded, while the files changed places %d times", succeeded, rounds, exchanged)
			if exchanged < rounds {
				t.Error("the files have changed places too rarely")
			}
		})
	}
}

// TestReplacedDirectory checks what happens if a program replaces a new directory by another file before it gets its content.
func TestReplacedDirectory(t *testing.T) {
	directory := files{"directory/file": "", "file": "", "link": arrow + "directory", "outside": arrow + "/"}.create(t)
	if err := unix.Mkfifo(directory+"/pipe", 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for name, want := range map[string]string{
		"directory": "", "link": "", "file": "not a directory", "pipe": "not a directory", "outside": "path escapes from parent",
	} {
		result := make(chan error, 1)
		go func() {
			opened, err := openNewDirectory(root, name)
			if err == nil {
				_, err = opened.Stat("file")
				opened.Close()
			}
			result <- err
		}()
		select {
		case err := <-result:
			expectError(t, err, want)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the function waits for another program", name)
		}
	}
}

// exchangeWith lets a file change places with all other files of the directory again and again, until the returned function is
// called. This function returns how often it happened.
func exchangeWith(t *testing.T, directory, file string) (stop func() int) {
	t.Helper()
	parent, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	started, stopping, result := make(chan struct{}), make(chan struct{}), make(chan int)
	go func() {
		defer parent.Close()
		count := 0
		for {
			select {
			case <-stopping:
				result <- count
				return
			default:
			}
			parent.Seek(0, io.SeekStart)
			names, _ := parent.Readdirnames(-1)
			for _, name := range names {
				if unix.Renameat2(int(parent.Fd()), name, int(parent.Fd()), file, unix.RENAME_EXCHANGE) != nil || name == file {
					continue
				}
				if count++; count == 1 {
					close(started)
				}
			}
		}
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the files cannot change places")
	}
	return func() int {
		close(stopping)
		return <-result
	}
}

// contents returns the content of all regular files in a directory, or of the file with this path.
func contents(t *testing.T, path string) string {
	t.Helper()
	var result strings.Builder
	err := filepath.WalkDir(path, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		result.Write(content)
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return result.String()
}

// moveByCopy moves a file as if it were on another file system.
func moveByCopy(ctx context.Context, source, destination Location) error {
	from, err := source.entry()
	if err != nil {
		return err
	}
	defer from.close()
	info, err := from.info()
	if err != nil {
		return err
	}
	to, err := destination.entry()
	if err != nil {
		return err
	}
	defer to.close()
	return moveCopy(ctx, from, info, to)
}

// TestMoveKeepsSource checks that nothing is lost if a move fails.
func TestMoveKeepsSource(t *testing.T) {
	t.Run("into itself", func(t *testing.T) {
		original := files{"tree/a": "a", "tree/b/c": "c"}
		for _, destination := range []string{"/tree/new", "/tree/b/new"} {
			directory := original.create(t)
			expectError(t, moveByCopy(t.Context(), onHost(directory+"/tree"), onHost(directory+destination)), "cannot be copied or moved into itself")
			expectFiles(t, directory, original)
		}
	})
	t.Run("special file", func(t *testing.T) {
		directory := files{"tree/a": "a"}.create(t)
		if err := unix.Mkfifo(directory+"/tree/pipe", 0o600); err != nil {
			t.Fatal(err)
		}
		expectError(t, moveByCopy(t.Context(), onHost(directory+"/tree"), onHost(directory+"/new")), "tree/pipe: not a regular file")
		expectFiles(t, directory, files{"tree/a": "a", "tree/pipe": fs.ModeNamedPipe.String()})
	})
	t.Run("read-only directories", func(t *testing.T) {
		// Nothing remains of the copy, although its first directory already has its final permissions when the error occurs.
		directory := files{"tree/a/b/file": "content"}.create(t)
		if err := unix.Mkfifo(directory+"/tree/pipe", 0o600); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/tree/a/b", "/tree/a"} {
			setMode(t, directory+path, 0o500)
			t.Cleanup(func() { setMode(t, directory+path, 0o700) })
		}
		err := moveByCopy(t.Context(), onHost(directory+"/tree"), onHost(directory+"/new"))
		if err == nil || !strings.HasSuffix(err.Error(), "/tree/pipe: not a regular file") {
			t.Errorf("got the error %v, want only one that explains the reason", err)
		}
		expectFiles(t, directory, files{"tree/a/b/file": "content", "tree/pipe": fs.ModeNamedPipe.String()})
	})
	t.Run("cancelled", func(t *testing.T) {
		directory := files{"tree/a": "a"}.createIn(t, otherFileSystem(t))
		target := t.TempDir()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := Move(ctx, onHost(directory+"/tree"), onHost(target)); !errors.Is(err, context.Canceled) {
			t.Errorf("error: %v, want %v", err, context.Canceled)
		}
		expectFiles(t, directory, files{"tree/a": "a"})
		expectFiles(t, target, files{})
	})
	t.Run("replaced", func(t *testing.T) {
		directory := files{"file": "old", "other": "new"}.create(t)
		from, err := onHost(directory + "/file").entry()
		if err != nil {
			t.Fatal(err)
		}
		defer from.close()
		info, err := from.info()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(directory+"/other", directory+"/file"); err != nil {
			t.Fatal(err)
		}
		expectError(t, removeSource(from, info), "it has been replaced")
		expectFiles(t, directory, files{"file": "new"})
	})
	t.Run("read-only source", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can delete everything")
		}
		directory := files{"file": "content"}.createIn(t, otherFileSystem(t))
		setMode(t, directory, 0o500)
		target := t.TempDir()
		err := Move(t.Context(), onHost(directory+"/file"), onHost(target))
		setMode(t, directory, 0o700)
		expectError(t, err, "has been copied, but the original cannot be deleted")
		expectFiles(t, directory, files{"file": "content"})
		expectFiles(t, target, files{"file": "content"})
	})
}
