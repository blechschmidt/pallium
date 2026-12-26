package sandbox

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// maxLinks is the maximum number of symbolic links in a path. It is the same as that of the kernel.
const maxLinks = 40

// host gives access to the files of the system. Its functions expect and return absolute paths without a slash at the end.
type host struct {
	root string // Tests use another root directory. By default, it is empty.
	// replaced contains files for which the session has its own version. On the host, some of them do not exist, or are links.
	replaced []string
	// hidden is a directory that programs only see if the profile contains a rule for it, or for something in it.
	hidden string
}

// splitPath returns the names in a path.
func splitPath(path string) []string {
	return slices.DeleteFunc(strings.Split(path, "/"), func(name string) bool { return name == "" })
}

// isPattern says whether a path can stand for several files.
func isPattern(path string) bool { return strings.ContainsAny(path, "*?[") }

// find returns the files that a path or a pattern stands for. As in a shell, "*", "?" and "[…]" do not stand for a dot at the
// beginning of a name. In this way, a pattern does not include hidden files by accident. "**" as a whole name stands for any
// number of directories, including none, but it does not follow symbolic links.
func (h host) find(pattern string) ([]string, error) {
	paths, names := []string{""}, splitPath(pattern)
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
				next = append(next, h.directoriesIn(directory)...)
			case isPattern(name):
				next = append(next, h.entries(directory, matches)...)
			default:
				next = append(next, directory+"/"+name)
			}
		}
		paths = next
	}
	return slices.DeleteFunc(paths, func(path string) bool {
		if strings.HasSuffix(pattern, "/") { // This stands for a directory.
			info, err := h.stat(path)
			return err != nil || !info.IsDir()
		}
		_, exists := h.readLink(path)
		return !exists
	}), nil
}

// entries returns the entries of a directory whose names match. If the directory cannot be read, there are none.
func (h host) entries(directory string, matches func(name string) bool) []string {
	entries, _ := os.ReadDir(h.root + directory + "/")
	var paths []string
	for _, entry := range entries {
		if matches(entry.Name()) {
			paths = append(paths, directory+"/"+entry.Name())
		}
	}
	return paths
}

// directoriesIn returns the directory itself and all directories below it that are not hidden.
func (h host) directoriesIn(directory string) []string {
	result := []string{directory}
	for _, path := range h.entries(directory, func(name string) bool { return !strings.HasPrefix(name, ".") }) {
		if info, err := os.Lstat(h.root + path); err == nil && info.IsDir() {
			result = append(result, h.directoriesIn(path)...)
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

// trace follows the symbolic links in a path. It returns the path of the file itself, or nothing if the file does not exist,
// and all links on the way.
func (h host) trace(name string) (string, []link) {
	var links []link
	where := ""
	for names := splitPath(name); len(names) > 0; {
		next := path.Join("/", where, names[0]) // This also resolves "..".
		names = names[1:]
		text, exists := h.readLink(next)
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

// stat returns information about a file of the host. It follows symbolic links.
func (h host) stat(path string) (fs.FileInfo, error) { return os.Stat(h.root + path) }

// readLink says whether a file exists. If it is a symbolic link, it also returns its text.
func (h host) readLink(path string) (text string, exists bool) {
	if slices.Contains(h.replaced, path) {
		return "", true
	}
	info, err := os.Lstat(h.root + path)
	if err == nil && info.Mode()&fs.ModeSymlink != 0 {
		text, err = os.Readlink(h.root + path)
	}
	return text, err == nil
}
