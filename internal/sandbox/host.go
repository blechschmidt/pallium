package sandbox

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
)

// maxLinks is the maximum number of symbolic links in a path. It is the same as that of the kernel.
const maxLinks = 40

// host gives access to the files of the system. Its functions expect and return absolute paths without a slash at the end.
type host struct {
	root string // Tests use another root directory. By default, it is empty.
	// replaced contains files for which the session has its own version. On the host, some of them do not exist, or are links.
	replaced []string
	// hidden contains directories that programs only see if the profile contains a rule for them, or for something in them.
	hidden []string
	// home is the mount for the home directory of the programs. It is only necessary if the profile makes something in this directory
	// available, but not the directory itself. Without a target, there is no such directory.
	home netns.Mount
	// programs is the user who runs the programs, with the IDs that this process sees. It is nil if mounts do not restrict the
	// programs, because they run as root.
	programs *netns.User
}

// lookup searches for files of the host. It also remembers the files about which it could not find out anything, although they
// may exist.
type lookup struct {
	host
	failures []failure
}

// failure is the reason why nothing is known about a file, or about the entries of a directory.
type failure struct {
	path string
	err  error
}

// failed remembers an error, unless it means that the file does not exist.
func (l *lookup) failed(path string, err error) {
	if err != nil && !slices.ContainsFunc([]error{unix.ENOENT, unix.ENOTDIR, unix.ELOOP, unix.ENAMETOOLONG}, func(missing error) bool {
		return errors.Is(err, missing)
	}) {
		l.failures = append(l.failures, failure{path, err})
	}
}

// splitPath returns the names in a path.
func splitPath(path string) []string {
	return slices.DeleteFunc(strings.Split(path, "/"), func(name string) bool { return name == "" })
}

// isPattern says whether a path can stand for several files.
func isPattern(path string) bool { return strings.ContainsAny(path, "*?[") }

// find returns the files in a directory that a path or a pattern stands for. The names are its part that is relative to the
// directory. As in a shell, "*", "?" and "[…]" do not stand for a dot at the beginning of a name. In this way, a pattern does not
// include hidden files by accident. "**" as a whole name stands for any number of directories, including none, but it does not
// follow symbolic links.
func (l *lookup) find(directory string, names []string, pattern string) ([]string, error) {
	paths := []string{strings.TrimSuffix(directory, "/")}
	for i, name := range names {
		if name == "**" && i == len(names)-1 {
			break // A rule for a directory applies to everything in it.
		}
		matches, err := compilePattern(name)
		if err != nil {
			return nil, fmt.Errorf("the pattern %s is invalid: %w", pattern, err)
		}
		var next []string
		for _, directory := range paths {
			switch {
			case name == "**":
				next = append(next, l.directoriesIn(directory)...)
			case isPattern(name):
				next = append(next, l.entries(directory, matches)...)
			default:
				next = append(next, directory+"/"+name)
			}
		}
		paths = next
	}
	return slices.DeleteFunc(paths, func(path string) bool {
		if strings.HasSuffix(pattern, "/") { // This stands for a directory.
			_, err := l.stat(path)
			l.failed(path, err)
			return err != nil
		}
		_, exists := l.readLink(path)
		return !exists
	}), nil
}

// entries returns the entries of a directory whose names match.
func (l *lookup) entries(directory string, matches func(name string) bool) []string {
	entries, err := os.ReadDir(l.root + directory + "/")
	l.failed(directory, err)
	var paths []string
	for _, entry := range entries {
		if matches(entry.Name()) {
			paths = append(paths, directory+"/"+entry.Name())
		}
	}
	return paths
}

// directoriesIn returns the directory itself and all directories below it that are not hidden.
func (l *lookup) directoriesIn(directory string) []string {
	result := []string{directory}
	for _, path := range l.entries(directory, func(name string) bool { return !strings.HasPrefix(name, ".") }) {
		info, err := os.Lstat(l.root + path)
		l.failed(path, err)
		if err == nil && info.IsDir() {
			result = append(result, l.directoriesIn(path)...)
		}
	}
	return result
}

// remainders returns the parts of a pattern that remain for what is in a directory if the beginning matches the path of the
// directory. Because of "**", there can be several ones.
func remainders(pattern, directory []string) ([][]string, error) {
	var result [][]string
	switch {
	case len(directory) == 0:
		return [][]string{pattern}, nil
	case len(pattern) == 0:
		return nil, nil
	case pattern[0] == "**":
		if !strings.HasPrefix(directory[0], ".") {
			var err error
			if result, err = remainders(pattern, directory[1:]); err != nil {
				return nil, err
			}
		}
		others, err := remainders(pattern[1:], directory)
		if err != nil {
			return nil, err
		}
		for _, other := range others {
			if !slices.ContainsFunc(result, func(known []string) bool { return len(known) == len(other) }) {
				result = append(result, other)
			}
		}
		return result, nil
	}
	matches, err := compilePattern(pattern[0])
	if err != nil || !matches(directory[0]) {
		return nil, err
	}
	return remainders(pattern[1:], directory[1:])
}

// compilePattern returns a function that compares names with a pattern.
func compilePattern(pattern string) (func(name string) bool, error) {
	var expression strings.Builder
	expression.WriteString(`(?s)\A`)
	for rest := pattern; rest != ""; {
		character, size := utf8.DecodeRuneInString(rest)
		rest = rest[size:]
		switch character {
		case '*':
			expression.WriteString(`.*`)
		case '?':
			expression.WriteString(`.`)
		case '[':
			// A closing bracket at the beginning is one of the characters. Without another one, the opening one is not special.
			start := 0
			if strings.HasPrefix(rest, "!") {
				start = 1
			}
			end := -1
			if start < len(rest) {
				end = strings.IndexByte(rest[start+1:], ']')
			}
			if end < 0 {
				expression.WriteString(`\[`)
				continue
			}
			end += start + 1
			expression.WriteString(`[`)
			if start == 1 {
				expression.WriteString(`^`)
			}
			expression.WriteString(strings.NewReplacer(`\`, `\\`, `[`, `\[`, `]`, `\]`, `^`, `\^`).Replace(rest[start:end]))
			expression.WriteString(`]`)
			rest = rest[end+1:]
		default:
			expression.WriteString(regexp.QuoteMeta(string(character)))
		}
	}
	expression.WriteString(`\z`)
	compiled, err := regexp.Compile(expression.String())
	if err != nil {
		return nil, err
	}
	showHidden := strings.HasPrefix(pattern, ".")
	return func(name string) bool {
		return (showHidden || !strings.HasPrefix(name, ".")) && compiled.MatchString(name)
	}, nil
}

// link is a symbolic link.
type link struct{ path, text string }

// trace follows the symbolic links in a path. It returns the path of the file itself, or nothing if the file does not exist,
// and all links on the way.
func (l *lookup) trace(name string) (string, []link) {
	var links []link
	where := ""
	for names := splitPath(name); len(names) > 0; {
		if names[0] == "." || names[0] == ".." { // This is only possible in a directory.
			if _, err := l.stat(where); err != nil {
				l.failed(where, err)
				return "", links
			}
		}
		next := path.Join("/", where, names[0]) // This also resolves "..".
		names = names[1:]
		text, exists := l.readLink(next)
		if !exists {
			return "", links
		}
		if text == "" {
			// The links in /proc depend on the process that uses them. In the sandbox, there is a new /proc.
			if where = next; where == "/proc" && !slices.Contains(names, "..") {
				return path.Join(append([]string{where}, names...)...), links
			}
			continue
		}
		if links = append(links, link{next, text}); len(links) > maxLinks {
			return "", links
		}
		if filepath.IsAbs(text) {
			where = ""
		} else {
			where = path.Dir(next)
		}
		names = append(splitPath(text), names...)
	}
	return path.Join("/", where), links
}

// readLink says whether a file exists. If it is a symbolic link, it also returns its text.
func (l *lookup) readLink(path string) (text string, exists bool) {
	if slices.Contains(l.replaced, path) {
		return "", true
	}
	name := l.root + cmp.Or(path, "/")
	info, err := os.Lstat(name)
	if err == nil && info.Mode()&fs.ModeSymlink != 0 {
		text, err = os.Readlink(name)
	}
	l.failed(path, err)
	return text, err == nil
}

// stat returns information about a directory of the host. It follows symbolic links.
func (h host) stat(directory string) (fs.FileInfo, error) { return os.Stat(h.root + directory + "/") }

// isCurrentUser says whether the programs have the user ID of this process.
func (h host) isCurrentUser() bool { return h.programs != nil && h.programs.UID == os.Getuid() }

// canChange says whether the programs could rename, delete or replace what is in a directory. This includes a directory whose
// permissions they could change first. If it is unknown, the answer is yes.
func (h host) canChange(directory string) bool {
	if h.programs == nil {
		return false
	}
	info, err := h.stat(directory)
	if err != nil {
		return true
	}
	file, mode := info.Sys().(*syscall.Stat_t), info.Mode().Perm()
	switch {
	case file.Uid == uint32(h.programs.UID), mode&0o002 != 0:
		return true
	case h.isCurrentUser():
		return unix.Access(h.root+directory, unix.W_OK) == nil
	case mode&0o020 == 0:
		return false
	}
	// With an access control list, these are the maximum permissions of everybody in the list, and not those of the group.
	_, err = unix.Getxattr(h.root+directory, "system.posix_acl_access", nil)
	return err == nil || slices.Contains(append(slices.Clone(h.programs.Groups), h.programs.GID), int(file.Gid))
}

// canEnter says whether the programs could access a file about which this process could not find out anything. The reason can
// be the permissions of the directory that contains it.
func (h host) canEnter(directory string) bool {
	if !h.isCurrentUser() {
		return h.programs != nil // For example, root has no access to some of the file systems that a user has mounted.
	}
	info, err := h.stat(directory)
	return err != nil || info.Sys().(*syscall.Stat_t).Uid == uint32(h.programs.UID) || unix.Access(h.root+directory, unix.X_OK) == nil
}
