package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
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
	// state is a directory that is already covered before the first mount.
	state string
	// home is the mount for the home directory of the programs. It is only necessary if the profile makes something in this directory
	// available, but not the directory itself. Without a target, there is no such directory.
	home netns.Mount
	// programs is the user who runs the programs, with the IDs that this process sees. It is nil if mounts do not restrict the
	// programs, because they run as root.
	programs *netns.User
}

// lookup searches for files. It also remembers the files of the host about which it could not find out anything, although they may
// exist. Only find and trace expect paths with symbolic links. For the other methods, there can only be one at the end.
type lookup struct {
	host
	// sandbox is the file system to which the paths belong. If it is nil, this is the host.
	sandbox  *view
	failures []failure
	// parent is another lookup that gets the failures instead, if it is not nil.
	parent *lookup
}

// failure is the reason why nothing is known about a file of the host, or about the entries of a directory.
type failure struct {
	path string
	err  error
}

// failed remembers an error, unless it means that the file does not exist.
func (l *lookup) failed(path string, err error) {
	if l.parent != nil {
		l.parent.failed(path, err)
		return
	}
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

// destination is where a path leads.
type destination struct {
	file   string // the path without symbolic links, or the one that the file would have if it does not exist
	links  []link // the links on the way
	exists bool
	// onHost says that a search in the sandbox has led to the host. The paths are those of the host then.
	onHost bool
}

// of returns the lookup for the file system to which the paths of a destination belong.
func (l *lookup) of(d destination) *lookup {
	if l.sandbox == nil || !d.onHost {
		return l
	}
	return &lookup{host: l.host, parent: l}
}

// match is a file or directory for which a path or pattern stands.
type match struct {
	name string // the path that matches
	destination
}

// find returns everything that matches a path or pattern, including links that lead nowhere. As in a shell, "*", "?" and "[…]" do not
// stand for a dot at the beginning of a name. In this way, a pattern does not include hidden files by accident. "**" as a whole name
// stands for any number of directories, including none, but it does not follow symbolic links. Because of links, there can be several
// files for one path, see follow.
func (l *lookup) find(pattern string) ([]match, error) {
	matches := []match{{destination: destination{file: "/", exists: true}}}
	names := splitPath(pattern)
	for i, name := range names {
		if name == "**" && i == len(names)-1 {
			break // A rule for a directory applies to everything in it.
		}
		fits, err := compilePattern(name)
		if err != nil {
			return nil, fmt.Errorf("the pattern %s is invalid: %w", pattern, err)
		}
		var next []match
		for _, directory := range matches {
			switch l := l.of(directory.destination); {
			case !directory.exists:
			case name == "**":
				next = append(next, l.directoriesIn(directory)...)
			case isPattern(name):
				for _, entry := range l.entries(directory.file) {
					if fits(entry.name) {
						next = append(next, l.enter(directory, entry.name)...)
					}
				}
			default:
				next = append(next, l.enter(directory, name)...)
			}
		}
		matches = next
	}
	if strings.HasSuffix(pattern, "/") { // This stands for a directory.
		matches = slices.DeleteFunc(matches, func(m match) bool { return !m.exists || !l.of(m.destination).isDirectory(m.file) })
	}
	return matches, nil
}

// enter returns what has the given name in a directory, or nothing.
func (l *lookup) enter(directory match, name string) []match {
	if _, exists := l.readLink(path.Join(directory.file, name)); !exists {
		return nil
	}
	var result []match
	for _, found := range l.follow(directory.destination, []string{name}) {
		result = append(result, match{directory.name + "/" + name, found})
	}
	return result
}

// directoriesIn returns the directory itself and all directories below it that are not hidden.
func (l *lookup) directoriesIn(directory match) []match {
	result := []match{directory}
	for _, entry := range l.entries(directory.file) {
		if entry.isDirectory && !strings.HasPrefix(entry.name, ".") {
			below := directory.destination
			below.file = path.Join(directory.file, entry.name)
			result = append(result, l.directoriesIn(match{directory.name + "/" + entry.name, below})...)
		}
	}
	return result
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

// trace follows a path and the symbolic links in it.
func (l *lookup) trace(name string) destination { return l.traceAll(name)[0] }

// traceAll is like trace, but it returns all destinations, see follow.
func (l *lookup) traceAll(name string) []destination {
	return l.follow(destination{file: "/", exists: true}, splitPath(name))
}

// follow is like trace, but the names continue a path that leads to an existing file or directory. In the sandbox, a link in a mount can
// lead to another file than on the host. The first result is the destination in the sandbox, and the others are those on the host.
func (l *lookup) follow(start destination, names []string) []destination {
	where, links := start.file, slices.Clip(start.links)
	var others []destination
	end := func(file string, exists bool) []destination {
		return append([]destination{{file: file, links: links, exists: exists, onHost: start.onHost}}, others...)
	}
	for len(names) > 0 {
		if inProc(where) && !slices.Contains(names, "..") {
			// The links in /proc depend on the process that uses them. In the sandbox, there is a new /proc.
			break
		}
		next := path.Join(where, names[0]) // This also resolves "..".
		text, exists := l.readLink(next)
		if names[0] == "." || names[0] == ".." { // This is only possible in a directory.
			exists = l.isDirectory(where)
		}
		if !exists {
			return end(path.Join(append([]string{where}, names...)...), false)
		}
		names = names[1:]
		if text == "" {
			where = next
			continue
		}
		if file, _ := l.locate(next); file != "" && file != next {
			directory := destination{file: path.Dir(file), exists: true, onHost: true}
			others = append(others, l.of(directory).follow(directory, append([]string{path.Base(file)}, names...))...)
		}
		if links = append(links, link{next, text}); len(links) > maxLinks {
			return end(next, false)
		}
		if path.IsAbs(text) {
			where = "/"
		}
		names = append(splitPath(text), names...)
	}
	return end(path.Join(append([]string{where}, names...)...), true)
}

// locate returns the path of a file on the host. If this is not a file of the host, the path is empty. The node contains the rules for
// the path in the sandbox, if there are any.
func (l *lookup) locate(name string) (string, *node) {
	if l.sandbox == nil {
		return name, nil
	}
	return l.sandbox.source(name)
}

// readLink says whether there is something at a path. If it is a symbolic link, the function also returns its text.
func (l *lookup) readLink(name string) (text string, exists bool) {
	file, n := l.locate(name)
	switch {
	case file == "" && n != nil && n.rule == nil: // It only exists because of the rules.
		return n.link, true
	case file == "":
		return "", n != nil
	case slices.Contains(l.replaced, file):
		return "", true
	}
	info, err := os.Lstat(l.root + file)
	if err == nil && info.Mode()&fs.ModeSymlink != 0 {
		text, err = os.Readlink(l.root + file)
	}
	l.failed(file, err)
	if err != nil && n != nil && n.link != "" { // The link takes this place if the directory is excluded.
		return n.link, true
	}
	return text, err == nil || n.isPlace()
}

// isDirectory says whether a path that exists is that of a directory.
func (l *lookup) isDirectory(name string) bool {
	file, n := l.locate(name)
	if file == "" {
		text, _ := l.readLink(name)
		return text == ""
	}
	_, err := l.stat(file)
	l.failed(file, err)
	return err == nil || n.isPlace()
}

// isNew says whether a directory is only necessary for a mount in it, but does not exist on the host yet.
func (l *lookup) isNew(name string) bool {
	file, n := l.locate(name)
	if file == "" || !n.isPlace() {
		return false
	}
	_, err := os.Lstat(l.root + file)
	return err != nil
}

// entry is something in a directory.
type entry struct {
	name        string
	isDirectory bool
}

// entries returns what is in a directory.
func (l *lookup) entries(directory string) []entry {
	file, n := l.locate(directory)
	var result []entry
	if n != nil { // The rules can replace or add something.
		for _, child := range n.children {
			text, exists := l.readLink(child.path)
			result = append(result, entry{path.Base(child.path), exists && text == "" && l.isDirectory(child.path)})
		}
	}
	if file == "" {
		return result
	}
	files, err := os.ReadDir(l.root + file + "/")
	l.failed(file, err)
	for _, info := range files {
		if n.child(info.Name()) == nil {
			result = append(result, entry{info.Name(), info.IsDir()})
		}
	}
	return result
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
