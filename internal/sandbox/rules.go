package sandbox

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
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

const (
	// procDirectory always contains the processes of the sandbox. Without it, pallium could not start programs.
	procDirectory = "/proc"
	// etcDirectory is not that of the host. Each session has its own version, and the changes to it are lost at the end.
	etcDirectory = "/etc"
)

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
// next directory above them. All methods except apply also work without a node, as if there were no rules.
type node struct {
	path string
	rule *rule
	// excluded says that the file of the host with this path is excluded, although the rule is about something else that takes its
	// place. Programs could see the file at another path.
	excluded bool
	// conflict is an error if two patterns contradict each other, unless there is a rule for the path itself.
	conflict error
	link     string // the text of a symbolic link, if this is one
	children []*node
	names    map[string]*node // the same nodes by their names
}

// view is the file system of a sandbox. All of its nodes are at the real paths of the files, which contain no symbolic links.
// The links themselves are in it, too. In this way, a rule applies to a file regardless of the path that programs use.
//
// Programs can change some of the files on which the rules depend, and thus the result of the rules in the next session. See
// the section "Sandbox" in doc/architecture.md for what this means.
type view struct {
	host host
	root node
	// checks find problems that depend on all rules.
	checks []func() error
	// warnings are messages for the user.
	warnings []string
}

// newView returns a file system in which there is nothing but /proc.
func newView(h host) *view {
	v := &view{host: h, root: node{path: "/", rule: &rule{kind: denied}}}
	v.node(procDirectory).rule = &rule{kind: mounted, mount: netns.Mount{Target: procDirectory, Type: "proc"}}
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

// existing returns the node with the given path, or nil if there is none.
func (v *view) existing(name string) *node {
	n := &v.root
	for _, part := range splitPath(name) {
		n = n.child(part)
	}
	return n
}

func (n *node) child(name string) *node {
	if n == nil {
		return nil
	}
	return n.names[name]
}

// contains says whether the function is true for something below this path. It visits everything until then.
func (n *node) contains(f func(*node) bool) bool {
	return n != nil && slices.ContainsFunc(n.children, func(child *node) bool { return f(child) || child.contains(f) })
}

func (n *node) hasRule(kind kind) bool { return n != nil && n.rule != nil && n.rule.kind == kind }

// excludesFile says whether programs have no access to the file of the host with this path, wherever they see it.
func (n *node) excludesFile() bool { return n.hasRule(denied) || n != nil && n.excluded }

// protects says whether the file of the host with this path, or something in it, is excluded.
func (n *node) protects() bool { return n.excludesFile() || n.contains((*node).excludesFile) }

// isPlace says whether there is a mount in this directory. If the directory does not exist, the init process creates it.
func (n *node) isPlace() bool {
	return n.contains(func(child *node) bool { return child.hasRule(allowed) || child.hasRule(mounted) })
}

// apply adds a rule for a file or directory.
func (n *node) apply(r rule) error {
	switch old := n.rule; {
	case old == nil, old.pattern && !r.pattern:
	case r.pattern && !old.pattern, old.custom && !r.custom:
		return nil
	case old.custom && old.kind != r.kind:
		err := fmt.Errorf("the rules for %s contradict each other: it is both %v and %v", n.path, old.kind, r.kind)
		if r.pattern { // Then, the old rule is one for a pattern as well.
			n.conflict, err = err, nil
		}
		return err
	}
	if n.hasRule(denied) && r.kind == mounted { // The mount only takes the place of the file at this path.
		n.excluded = true
	}
	if !r.pattern {
		n.conflict = nil
	}
	n.rule = &r
	return nil
}

// isVisible says whether programs see the file of the host at the given path, as far as the rules so far are concerned.
func (v *view) isVisible(name string) bool {
	visible := false
	n := &v.root
	for _, part := range splitPath(name) {
		if n = n.child(part); n == nil {
			break
		}
		if n.rule != nil {
			visible = n.rule.kind == allowed
		}
	}
	return visible
}

// source returns the path on the host of the file that programs see at a path in the sandbox, as far as the rules so far are concerned.
// The path must not contain links. If there is no file of the host, the result is empty. This function does not consider what is
// excluded. It also returns the node with the path, if there is one.
func (v *view) source(name string) (string, *node) {
	file, n := "", &v.root
	for _, part := range splitPath(name) {
		n = n.child(part)
		switch {
		case n.hasRule(allowed):
			file = n.path
		case n.hasRule(mounted) && isBind(n.rule.mount):
			file = n.rule.mount.Source
		case n.hasRule(mounted):
			file = ""
		case file != "":
			file = path.Join(file, part)
		}
	}
	return file, n
}

// isAvailable says whether programs see a file of the host at any path.
func (v *view) isAvailable(name string) bool { return v.isVisible(name) || v.isMounted(name, false) }

// isChangeable says whether the programs can change what is in a directory of the host, regardless of the path at which they see it. In
// /etc, they usually only change the files of the session.
func (v *view) isChangeable(directory string) bool {
	isAvailable := v.isAvailable(directory)
	if isInside(directory, etcDirectory) {
		isAvailable = v.isMounted(directory, true)
	}
	return isAvailable && v.host.canChange(directory)
}

// isReplaceable says whether the programs could put something else in the place of what is in a directory of the host. For this, it is
// sufficient if they can rename the directory or one above it. This is not possible if it is excluded, see [netns.Restrictions].
func (v *view) isReplaceable(directory string) bool {
	return v.isAvailable(directory) && (v.isChangeable(directory) || directory != "/" && v.isReplaceable(path.Dir(directory)))
}

// isMounted says whether programs see a file of the host because of a bind mount. The last argument says whether it has to be the
// original, see [netns.Mount].
func (v *view) isMounted(name string, original bool) bool {
	return v.root.contains(func(n *node) bool {
		if !n.hasRule(mounted) || !isBind(n.rule.mount) || original && !n.rule.mount.Original || !isInside(name, n.rule.mount.Source) {
			return false
		}
		source, isExcluded := v.existing(n.rule.mount.Source), false
		for _, part := range splitPath(strings.TrimPrefix(name, n.rule.mount.Source)) {
			if source = source.child(part); source.excludesFile() || source.hasRule(allowed) {
				isExcluded = source.excludesFile()
			}
		}
		return !isExcluded
	})
}

func isBind(m netns.Mount) bool { return m.Type == "" && !m.Link && !m.Deny }

// isInside says whether a path is that of a directory, or of something in it.
func isInside(name, directory string) bool {
	return directory == "/" || name == directory || strings.HasPrefix(name, directory+"/")
}

// add adds a rule for all files of the host that match a path or pattern. Those that do not exist are ignored.
func (v *view) add(pattern string, r rule) error {
	return v.addFound(&lookup{host: v.host}, pattern, r)
}

// excludeVisible excludes the files that programs see at a path or pattern. They can be other ones than those of the host with this path,
// because of the mounts and because the links on the way lead to another place. If a link in a mount leads to a different file on the
// host, the user could mean either of them, so both are excluded. The rule is always at the path on the host, so that a file is not
// available at any path. All mounts have to be known already.
func (v *view) excludeVisible(pattern string) error {
	return v.addFound(&lookup{host: v.host, sandbox: v}, pattern, rule{kind: denied, custom: true})
}

// addFound adds a rule for everything that matches a path or pattern.
func (v *view) addFound(search *lookup, pattern string, r rule) error {
	matches, err := search.find(pattern)
	if err != nil {
		return err
	}
	name := path.Join("/", pattern)
	isSingle := !isPattern(pattern) || len(matches) > 0 && !slices.ContainsFunc(matches, func(m match) bool { return m.name != name })
	r.pattern = !isSingle
	exists := false
	for _, m := range matches {
		if r.kind == allowed {
			for _, link := range m.links {
				v.node(link.path).link = link.text
			}
		}
		if inProc(m.file) {
			switch {
			case r.kind == allowed || len(m.links) > 0: // All of it is accessible anyway, but maybe not a link to it.
				continue
			case v.host.ofProcess(m.file) && r.pattern:
				continue
			case v.host.ofProcess(m.file):
				return errProc
			}
		}
		if !m.exists {
			continue
		}
		if m.file == "/" && r.kind == allowed {
			return fmt.Errorf("%s stands for the root directory, which cannot be available as a whole. Use the pattern /* instead", pattern)
		}
		if r.kind == allowed && r.custom {
			v.checkLinks(search, m.destination)
		}
		fileSystem := search.of(m.destination)
		file, n := fileSystem.locate(m.file)
		isNew := fileSystem.isNew(m.file)
		exists = exists || !isNew
		if file == "" || n.hasRule(mounted) || isNew { // The rule is about the mount itself, or about a directory for it.
			file = m.file
		}
		if own, _ := search.locate(file); own != file && (file != m.file || m.onHost) {
			v.node(file).excluded = true // The path in the rule is another one, so the rule is not about what programs see at this one.
			continue
		}
		if err := v.node(file).apply(r); err != nil {
			return err
		}
	}
	if r.kind == denied && isSingle {
		for _, target := range search.traceAll(name) {
			if fileSystem := search.of(target); exists || len(search.failures) > 0 {
				v.checkLinks(fileSystem, target)
			} else {
				v.checkMissing(fileSystem, target, pattern)
			}
		}
	}
	v.checkFailures(pattern, r.kind, search.failures)
	return nil
}

// checkLinks makes sure that the programs do not decide where the path of a rule leads. In the next session, a link could lead to
// another file. The one of this session could already be in the place of a file that the user has excluded.
func (v *view) checkLinks(search *lookup, target destination) {
	file, _ := search.locate(target.file)
	for _, link := range target.links {
		name, _ := search.locate(link.path)
		if name == "" {
			continue // Programs cannot change the links that only exist because of the rules.
		}
		v.checks = append(v.checks, func() error {
			if !v.isReplaceable(path.Dir(name)) {
				return nil
			}
			return fmt.Errorf("%s is a symbolic link, and the programs in the sandbox could change where it leads. Use the path %s instead",
				name, cmp.Or(file, target.file))
		})
	}
}

// checkMissing warns the user if a path that does not exist should be excluded, but only if the programs could have renamed the file, or
// could have replaced something on the way to it by a link.
func (v *view) checkMissing(search *lookup, target destination, pattern string) {
	var directories []string
	if file, _ := search.locate(target.file); file != "" {
		directories = append(directories, v.nearestDirectory(file))
	}
	for _, link := range target.links {
		if name, _ := search.locate(link.path); name != "" {
			directories = append(directories, path.Dir(name))
		}
	}
	v.checks = append(v.checks, func() error {
		warning := fmt.Sprintf("The sandbox does not exclude %s, because there is no such file. If it has got another name, programs can access it.", pattern)
		if slices.ContainsFunc(directories, v.isReplaceable) && !slices.Contains(v.warnings, warning) {
			v.warnings = append(v.warnings, warning)
		}
		return nil
	})
}

// checkHidden warns the user if programs could put another directory in the place of one that pallium uses in later sessions. The
// profile does not contain these directories, so this is no reason not to start.
func (v *view) checkHidden(directory string, target destination) {
	const consequence = "In the next session, pallium would use their configuration, or start their programs outside of the sandbox."
	v.checks = append(v.checks, func() error {
		for _, link := range target.links {
			if v.isReplaceable(path.Dir(link.path)) {
				v.warnings = append(v.warnings, fmt.Sprintf("Programs could replace the symbolic link %s. %s Use a directory instead of the link.", link.path, consequence))
				return nil
			}
		}
		if !target.exists && v.isReplaceable(v.nearestDirectory(target.file)) {
			v.warnings = append(v.warnings, fmt.Sprintf("Programs could create the directory %s, because it does not exist. %s", directory, consequence))
		}
		return nil
	})
}

// checkFailures makes sure that a rule excludes everything that it should. If it is unknown whether a file exists, this only
// matters if the programs could access it. In the case of other rules, something may be missing in the sandbox.
func (v *view) checkFailures(pattern string, kind kind, failures []failure) {
	for _, failure := range failures {
		err := fmt.Errorf("it is unknown for which files the rule %s applies: %w", pattern, failure.err)
		if kind == allowed {
			if !v.host.isCurrentUser() || !errors.Is(failure.err, fs.ErrPermission) { // Otherwise, programs cannot access it either.
				v.warnings = append(v.warnings, err.Error())
			}
			continue
		}
		v.checks = append(v.checks, func() error {
			if directory := v.nearestDirectory(failure.path); v.isAvailable(directory) && v.host.canEnter(directory) {
				return err
			}
			return nil
		})
	}
}

// nearestDirectory returns the real path of a directory if it is accessible, or else of the next one above it.
func (v *view) nearestDirectory(name string) string {
	for {
		if _, err := v.host.stat(name); err == nil {
			if target := (&lookup{host: v.host}).trace(name); target.exists {
				return target.file
			}
		}
		if name = path.Dir(name); name == "/" {
			return name
		}
	}
}

var errProc = fmt.Errorf("%s and the directories of the processes in it cannot be excluded or replaced. There are only those of "+
	"the sandbox", procDirectory)

func inProc(name string) bool { return isInside(name, procDirectory) }

// ofProcess says whether a path in /proc is that of all processes, or belongs to one of them. The sandbox has others.
func (h host) ofProcess(name string) bool {
	names := splitPath(name)
	if len(names) == 1 {
		return true
	}
	search := lookup{host: h}
	link, _ := search.readLink(path.Join("/", names[0], names[1])) // Every link leads to the directory of the current process.
	_, err := strconv.Atoi(names[1])
	return link != "" || err == nil
}

// place adds a mount. The files of the host that are visible have to be known already, because the path can contain links.
func (v *view) place(m netns.Mount, custom bool) error {
	search := &lookup{host: v.host}
	if isBind(m) && custom {
		source := search.trace(m.Source)
		if !source.exists {
			err := error(unix.ENOENT)
			if len(search.failures) > 0 {
				err = search.failures[0].err
			}
			return fmt.Errorf("cannot mount %v: %w", m, &fs.PathError{Op: "open", Path: m.Source, Err: err})
		}
		v.checkLinks(search, source)
		m.Source = source.file
	}
	target, err := v.mountPoint(m.Target)
	if err != nil {
		return fmt.Errorf("cannot mount %v: %w", m, err)
	}
	v.checkLinks(search, target)
	m.Target = target.file
	if inProc(m.Target) && v.host.ofProcess(m.Target) {
		return errProc
	}
	return v.node(m.Target).apply(rule{kind: mounted, mount: m, custom: custom})
}

// mountPoint returns where the path for a mount leads. As far as it is in another mount, the links are not included, because the order of
// the mounts in the profile must not matter. If there is a link at the end that only exists because of the rules, the mount replaces it.
func (v *view) mountPoint(name string) (destination, error) {
	where, names := "/", splitPath(name)
	var links []link
	for len(names) > 0 {
		next := path.Join(where, names[0])
		names = names[1:]
		text := ""
		if v.isVisible(next) {
			text, _ = (&lookup{host: v.host}).readLink(next)
		} else if n := v.existing(next); n != nil && n.rule == nil && len(names) > 0 {
			text = n.link
		}
		if text == "" {
			where = next
			continue
		}
		if links = append(links, link{next, text}); len(links) > maxLinks {
			return destination{}, unix.ELOOP
		}
		if path.IsAbs(text) {
			where = "/"
		}
		names = append(splitPath(text), names...)
	}
	return destination{file: where, links: links}, nil
}

// layout is the result of the rules.
type layout struct {
	mounts []netns.Mount
	// excluded contains the files and directories of the host that are excluded, or contain something that is, and that only a mount
	// keeps programs from renaming.
	excluded []string
	warnings []string
}

// mounts returns everything that is necessary for the file system. Directories come before what is in them.
func (v *view) mounts() (layout, error) {
	for _, check := range v.checks {
		if err := check(); err != nil {
			return layout{}, err
		}
	}
	var err error
	if v.root.contains(func(n *node) bool { err = n.conflict; return err != nil }) {
		return layout{}, err
	}
	b := builder{view: v, layout: layout{mounts: []netns.Mount{emptyDirectory("/")}, warnings: v.warnings}}
	b.addEntries("/", &v.root, content{kind: nothing, origin: "/", rules: &v.root})
	if state := (&lookup{host: v.host}).trace(v.host.state).file; v.host.state != "" && v.isReplaceable(path.Dir(state)) {
		b.excluded = append(b.excluded, state)
	}
	for i := range b.mounts {
		if m := &b.mounts[i]; isBind(*m) {
			// Programs cannot create links in /proc, and some of those of the kernel are useful.
			m.Exact = !inProc(m.Source)
			// Otherwise, programs could for example configure libraries for programs that run as root of the set.
			m.ReadOnly = !m.Original && isInside(m.Source, etcDirectory)
		} else if !m.Deny {
			m.Exact = true
		}
	}
	return b.layout, nil
}

// content is what programs see at a path if there is no rule for this path itself.
type content struct {
	kind contentKind
	// origin is the path of the file on the host. If the directory above it is excluded, it is the path that the file would have.
	origin string
	// rules contains the rules for this file at its own path. They also apply here if the directory is available at a second path.
	rules *node
	// original is that of the mount, see [netns.Mount].
	original bool
	// changeable says that the programs could rename the file, or a directory above it.
	changeable bool
}

type contentKind int

const (
	nothing  contentKind = iota // There is only what rules make available.
	hostFile                    // the file of the host
	newFile                     // something in a new file system
)

// entry returns the content of an entry in a directory with this content.
func (c content) entry(name string, changeable bool) content {
	if c.origin != "" {
		c.origin, c.rules = path.Join(c.origin, name), c.rules.child(name)
	}
	c.changeable = c.changeable || changeable
	return c
}

// builder converts the rules to mounts.
type builder struct {
	view *view
	layout
}

// add adds the mounts for a path in the sandbox, and for everything below it. The node contains the rules for this path.
func (b *builder) add(target string, n *node, c content) {
	isHost := c.origin == target // The rules are the same ones in this case.
	count, before := len(b.mounts), c
	switch {
	case target == procDirectory: // It is part of every new root directory.
		c = content{kind: newFile}
	case n.hasRule(mounted):
		m := n.rule.mount
		b.mounts = append(b.mounts, m)
		c = content{kind: newFile}
		if isBind(m) {
			c = content{kind: hostFile, origin: m.Source, rules: b.view.existing(m.Source), original: m.Original}
		}
		if isBind(m) && m.Source == "/" && !m.Original && !n.child(path.Base(etcDirectory)).hasRule(mounted) {
			// This directory is the only one that belongs to the session, so it needs other settings, see mounts.
			b.mounts = append(b.mounts, netns.Mount{Source: etcDirectory, Target: path.Join(target, etcDirectory)})
		}
	case n.hasRule(allowed):
		if c.kind != hostFile || !isHost {
			b.mounts = append(b.mounts, netns.Mount{Source: target, Target: target})
			c = content{origin: target, rules: n}
		}
		c.kind = hostFile
	case c.rules.excludesFile():
		b.exclude(target, n, c, true)
		c.kind = nothing
	case n.hasRule(denied) && n.rule.custom:
		// The rule is about the file of the host with this path, but the user can also mean what takes its place. A link on the way
		// is no reason for an error then, because the worst that it can do is to hide something else.
		b.exclude(target, n, content{kind: c.kind}, false)
		c = content{kind: nothing}
	case n != nil && n.link != "":
		if c.kind != hostFile { // Otherwise, it exists already, or something else has taken its place.
			b.mounts = append(b.mounts, netns.Mount{Source: n.link, Target: target, Link: true})
		}
	case !isHost && c.rules.hasRule(allowed) && c.kind == nothing:
		b.mounts = append(b.mounts, netns.Mount{Source: c.origin, Target: target, Original: c.original})
		c.kind = hostFile
	}
	if len(b.mounts) > count && before.kind == hostFile && before.changeable && before.rules.protects() {
		b.excluded = append(b.excluded, before.origin)
	}
	switch {
	case len(b.mounts) > count: // The rules already determine what is there.
	case b.needsProtection(n, c):
		b.mounts = append(b.mounts, netns.Mount{Source: c.origin, Target: target, Original: c.original})
	case c.kind == nothing && target == b.view.host.home.Target && permitsBelow(n, c):
		b.mounts = append(b.mounts, b.emptyDirectory(target))
	}
	b.addEntries(target, n, c)
}

// addEntries adds the mounts for everything in a directory.
func (b *builder) addEntries(target string, n *node, c content) {
	if n == nil && c.rules == nil {
		return
	}
	var names []string
	for _, source := range []*node{n, c.rules} {
		if source != nil {
			for _, child := range source.children {
				if name := path.Base(child.path); !slices.Contains(names, name) {
					names = append(names, name)
				}
			}
		}
	}
	isLost := isInside(c.origin, etcDirectory) && !c.original // Then, the changes only have an effect in this session.
	changeable := c.kind == hostFile && !isLost && b.view.host.canChange(c.origin)
	for _, name := range names {
		b.add(path.Join(target, name), n.child(name), c.entry(name, changeable))
	}
}

// exclude covers a path. What other rules permit below it is mounted into an empty directory. For exact, see [netns.Mount].
func (b *builder) exclude(target string, n *node, c content, exact bool) {
	if c.kind == nothing {
		return
	}
	if permitsBelow(n, c) {
		b.mounts = append(b.mounts, b.emptyDirectory(target))
	} else {
		b.mounts = append(b.mounts, netns.Mount{Target: target, Deny: true, Exact: exact})
	}
}

// permitsBelow says whether programs can access something in a directory whose other content they do not see.
func permitsBelow(n *node, c content) bool {
	return n.contains(func(child *node) bool { return child.link != "" || child.rule != nil && child.rule.kind != denied }) ||
		c.rules.contains(func(child *node) bool { return child.hasRule(allowed) })
}

// needsProtection says whether the programs could rename a directory that contains a path with a rule. The rule would have no
// effect in the next session. The kernel does not permit to rename the place of a mount, so another mount prevents this.
func (b *builder) needsProtection(n *node, c content) bool {
	if c.kind != hostFile || !c.changeable {
		return false
	}
	hasRules := n.contains(func(child *node) bool { return child.hasRule(denied) || child.hasRule(mounted) }) || c.rules.protects()
	if !hasRules {
		return false
	}
	file := (&lookup{host: b.view.host}).trace(c.origin)
	return file.exists && len(file.links) == 0 // The place of a mount does not have to exist yet.
}

// emptyDirectory returns a mount for a directory that only contains what other mounts put into it. Many programs do not work if they
// cannot store anything in the home directory, so this one is an exception.
func (b *builder) emptyDirectory(target string) netns.Mount {
	if home := b.view.host.home; target == home.Target {
		return home
	}
	return emptyDirectory(target)
}

// emptyDirectory is like [builder.emptyDirectory], but the directory is not the home directory. The mount is read-only. Otherwise,
// programs could provide libraries or settings there for others that run as root of the set, for example in place of the link /lib64.
func emptyDirectory(path string) netns.Mount {
	return netns.Mount{
		Source: "pallium", Target: path, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV, Options: map[string]string{"mode": "0755"},
		ReadOnly: true,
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
