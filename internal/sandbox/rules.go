package sandbox

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
)

// The default rules. If you change them, change the section "File system" in doc/overview.md as well.
var (
	// systemFiles are the files of the host that most programs need. Some of them are below others. They remain accessible
	// if a profile excludes only a pattern such as /usr/*.
	systemFiles = []string{
		"/usr", "/usr/lib", "/usr/lib64", "/usr/share", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc",
		"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty",
	}
	// deviceLinks are the links that programs expect in /dev.
	deviceLinks = []link{
		{"/dev/fd", "/proc/self/fd"}, {"/dev/stdin", "/proc/self/fd/0"}, {"/dev/stdout", "/proc/self/fd/1"},
		{"/dev/stderr", "/proc/self/fd/2"}, {"/dev/ptmx", "pts/ptmx"},
	}
	// newFileSystems take the place of directories that the programs of the host share.
	newFileSystems = []config.FSMount{
		{Target: "/tmp", Type: "tmpfs"}, {Target: "/run", Type: "tmpfs"}, {Target: "/sys", Type: "sysfs"},
		{Target: "/var/tmp", Type: "tmpfs"}, {Target: "/dev/shm", Type: "tmpfs"}, {Target: "/dev/mqueue", Type: "mqueue"},
		{Target: "/dev/pts", Type: "devpts"},
	}
)

// procDirectory always contains the processes of the sandbox. Without it, pallium could not start programs.
const procDirectory = "/proc"

// kind is what a rule does with a file or directory.
type kind int

const (
	denied  kind = iota // Programs have no access, except for what other rules permit below.
	allowed             // Programs see the file of the host.
	mounted             // Programs see something else.
)

func (k kind) String() string { return []string{"excluded", "permitted", "replaced"}[k] }

// rule says what programs see at a path.
type rule struct {
	kind  kind
	mount netns.Mount // for the kind mounted
	// pattern says that the path matches a pattern. A rule for the path itself takes precedence.
	pattern bool
	// custom says that the rule is part of the profile. It replaces a default rule.
	custom bool
}

// node is a file or directory in the sandbox. Those without a rule have the content that results from the rule for the
// next directory above them.
type node struct {
	path     string
	rule     *rule
	link     string // the text of a symbolic link, if this is one
	children []*node
	names    map[string]*node // the same nodes by their names
}

// view is the file system of a sandbox. All of its nodes are at the real paths of the files, which contain no symbolic links.
// The links themselves are in it, too. In this way, a rule applies to a file regardless of the path that programs use.
type view struct {
	host host
	root node
}

// newView returns a file system in which there is nothing but /proc.
func newView(h host) *view {
	v := &view{host: h, root: node{path: "/", rule: &rule{kind: denied}}}
	v.node(procDirectory).rule = &rule{kind: mounted}
	return v
}

// node returns the node with the given path, and creates it if necessary.
func (v *view) node(name string) *node {
	n := &v.root
	for _, part := range splitPath(name) {
		child := n.names[part]
		if child == nil {
			child = &node{path: path.Join(n.path, part)}
			n.children = append(n.children, child)
			if n.names == nil {
				n.names = make(map[string]*node)
			}
			n.names[part] = child
		}
		n = child
	}
	return n
}

// isVisible says whether programs see the file of the host at the given path, as far as the rules so far are concerned.
func (v *view) isVisible(name string) bool {
	visible := false
	n := &v.root
	for _, part := range splitPath(name) {
		if n = n.names[part]; n == nil {
			break
		}
		if n.rule != nil {
			visible = n.rule.kind == allowed
		}
	}
	return visible
}

// apply adds a rule for a file or directory.
func (n *node) apply(r rule) error {
	switch old := n.rule; {
	case old == nil, old.pattern && !r.pattern:
	case r.pattern && !old.pattern, old.custom && !r.custom:
		return nil
	case old.custom && old.kind != r.kind:
		return fmt.Errorf("the rules for %s contradict each other: it is both %v and %v", n.path, old.kind, r.kind)
	}
	n.rule = &r
	return nil
}

// add adds a rule for all files that match a path or pattern. Those that do not exist are ignored.
func (v *view) add(pattern string, r rule) error {
	paths, err := v.host.find(pattern)
	if err != nil {
		return err
	}
	r.pattern = isPattern(pattern) && !slices.Equal(paths, []string{path.Clean(pattern)})
	for _, name := range paths {
		file, links := v.host.trace(name)
		if r.kind == allowed {
			for _, link := range links {
				v.node(link.path).link = link.text
			}
		}
		if inProc(file) {
			switch {
			case r.kind == allowed || len(links) > 0: // All of it is accessible anyway, but maybe not a link to it.
				continue
			case v.host.ofProcess(file) && r.pattern:
				continue
			case v.host.ofProcess(file):
				return errProc
			}
		}
		if file == "" {
			continue
		}
		if err := v.node(file).apply(r); err != nil {
			return err
		}
	}
	return nil
}

var errProc = fmt.Errorf("%s and the directories of the processes in it cannot be excluded or replaced. There are only those of "+
	"the sandbox", procDirectory)

func inProc(name string) bool {
	return name == procDirectory || strings.HasPrefix(name, procDirectory+"/")
}

// ofProcess says whether a path in /proc is that of all processes, or belongs to one of them. The sandbox has others.
func (h host) ofProcess(name string) bool {
	names := splitPath(name)
	if len(names) == 1 {
		return true
	}
	link, _ := h.readLink(path.Join("/", names[0], names[1])) // Every link leads to the directory of the current process.
	_, err := strconv.Atoi(names[1])
	return link != "" || err == nil
}

// place adds a mount. The files of the host that are visible have to be known already, because the path can contain links.
func (v *view) place(m netns.Mount, custom bool) error {
	where, names := "/", splitPath(m.Target)
	for links := 0; len(names) > 1; {
		next := path.Join(where, names[0])
		names = names[1:]
		text := ""
		if n := v.node(next); n.rule == nil {
			text = n.link
		}
		if v.isVisible(next) {
			text, _ = v.host.readLink(next)
		}
		if text == "" {
			where = next
			continue
		}
		if links++; links > maxLinks {
			return fmt.Errorf("cannot mount %v: %w", m, unix.ELOOP)
		}
		if path.IsAbs(text) {
			where = "/"
		}
		names = append(splitPath(text), names...)
	}
	m.Target = path.Join(append([]string{where}, names...)...)
	if inProc(m.Target) && v.host.ofProcess(m.Target) {
		return errProc
	}
	return v.node(m.Target).apply(rule{kind: mounted, mount: m, custom: custom})
}

// content is what programs see in a directory if there is no other rule.
type content int

const (
	nothing    content = iota // an empty directory, in which only the rules make something appear
	sameAsHost                // the directory of the host with the same path
	other                     // the content of a mount
)

// mounts returns everything that is necessary for the file system. Directories come before what is in them.
func (v *view) mounts() []netns.Mount {
	mounts := []netns.Mount{emptyDirectory("/")}
	for _, child := range v.root.children {
		mounts = v.append(mounts, child, nothing)
	}
	return mounts
}

func (v *view) append(mounts []netns.Mount, n *node, parent content) []netns.Mount {
	current := parent
	switch {
	case n.rule == nil && n.link == "":
	case n.rule == nil && parent == nothing:
		mounts = append(mounts, netns.Mount{Source: n.link, Target: n.path, Link: true})
	case n.rule == nil || n.rule.kind == allowed:
		if file, _ := v.host.trace(n.path); parent != sameAsHost && file != "" {
			mounts = append(mounts, netns.Mount{Source: n.path, Target: n.path})
		}
		current = sameAsHost
	case n.path == procDirectory: // It is part of every new root directory.
		current = other
	case n.rule.kind == mounted:
		mounts, current = append(mounts, n.rule.mount), other
	case parent == other && !n.rule.custom: // This default rule is about the directory of the host.
	default:
		if parent != nothing && n.permits() {
			mounts = append(mounts, emptyDirectory(n.path))
		} else if parent != nothing {
			mounts = append(mounts, netns.Mount{Target: n.path, Deny: true})
		}
		current = nothing
	}
	for _, child := range n.children {
		mounts = v.append(mounts, child, current)
	}
	return mounts
}

// permits says whether programs have access to something below a directory that is excluded.
func (n *node) permits() bool {
	return slices.ContainsFunc(n.children, func(child *node) bool {
		return child.link != "" || child.rule != nil && child.rule.kind != denied || child.permits()
	})
}

// emptyDirectory returns a mount for a directory that only contains what other mounts put into it.
func emptyDirectory(path string) netns.Mount {
	return netns.Mount{
		Source: "pallium", Target: path, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV, Options: map[string]string{"mode": "0755"},
	}
}

// newFileSystem returns a mount for a new file system with useful options.
func newFileSystem(m config.FSMount) netns.Mount {
	result := netns.Mount{Target: m.Target, Type: m.Type, Flags: unix.MS_NOSUID | unix.MS_NODEV}
	switch m.Type {
	case "devpts":
		// Without these options, only root could create terminals.
		result.Flags = unix.MS_NOSUID | unix.MS_NOEXEC
		result.Options = map[string]string{"newinstance": "", "ptmxmode": "0666", "mode": "0620"}
	case "sysfs":
		result.Flags |= unix.MS_NOEXEC | unix.MS_RDONLY
	case "mqueue", "proc":
		result.Flags |= unix.MS_NOEXEC
	}
	return result
}
