// Package sandbox restricts the files that the programs of a session can access, and creates virtual users.
package sandbox

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/transfer"
)

// Settings are what a sandbox depends on.
type Settings struct {
	Config config.Sandbox
	// Root says whether the user has root privileges. The current process always sees itself as root.
	Root bool
	// Account is the one for the programs, see [FindAccount].
	Account Account
	// Homes is the directory with the files of the virtual users.
	Homes string
	// Hidden contains the directories in which pallium stores its files. The programs must not see them, because they contain
	// passwords, the files of all virtual users, and programs that pallium starts outside of the sandbox.
	Hidden []string
	// State is the directory with the sockets for the control of the sessions. The init process covers it, see [netns.Config].
	State string
	// Programs replaces external programs. It comes from the global configuration.
	Programs map[string]string
}

// Sandbox describes the restrictions for the last namespaces of a session.
type Sandbox struct {
	Settings
	layout layout
	guard  *guard // nil if programs have access to all files
	// disableMountNamespaces says that programs must not create mount namespaces, because they could read excluded files there.
	disableMountNamespaces bool
	files                  map[string]netns.File
	gvisor                 *gvisor.Installation // nil if the programs run on the kernel of the host
}

// RestrictsFiles says whether programs can only access some of the files.
func RestrictsFiles(c config.Sandbox) bool { return c.VirtualUser != nil || c.Paths != nil }

// Restricts says whether there is any restriction. By default, only the network is isolated.
func Restricts(c config.Sandbox) bool {
	return RestrictsFiles(c) || c.User != "" || c.GVisor || c.DisableUserNamespaces
}

// Unavailable returns the paths and patterns in the rules that should make something available, but do not because of gVisor.
func Unavailable(c config.Sandbox) []string {
	if !c.GVisor || c.Paths == nil {
		return nil
	}
	names := slices.Clone(c.Paths.Whitelist)
	for _, m := range c.Paths.Bind {
		names = append(names, m.Target)
	}
	for _, m := range c.Paths.FSMount {
		names = append(names, m.Target)
	}
	return slices.DeleteFunc(names, func(name string) bool { return !gvisor.Covers(name) })
}

// New prepares the sandbox of a session. If there is a virtual user without a home directory, it creates one.
func New(ctx context.Context, settings Settings) (*Sandbox, error) {
	s := &Sandbox{Settings: settings}
	if settings.Config.GVisor {
		installation, err := gvisor.Find(settings.Programs)
		if err != nil {
			return nil, err
		}
		s.gvisor = &installation
	}
	if !RestrictsFiles(settings.Config) {
		return s, nil
	}
	var mounts []netns.Mount
	if user := settings.Config.VirtualUser; user != nil {
		s.files = settings.Account.files(settings.Config.Hostname)
		home, err := s.home(ctx, *user)
		if err != nil {
			return nil, err
		}
		mounts = append(mounts, home)
		for _, path := range slices.Sorted(maps.Keys(s.files)) { // They have to exist even without the rest of /etc.
			mounts = append(mounts, netns.Mount{Source: path, Target: path})
		}
	}
	if directory := settings.Account.RuntimeDir; directory != "" {
		mounts = append(mounts, settings.Account.PrivateDirectory(directory))
	}
	h := host{
		replaced: append(slices.Collect(maps.Keys(s.files)), dns.ResolvConfPath), hidden: settings.Hidden, state: settings.State, programs: s.programs(),
	}
	if home := sysutil.Variable(settings.Account.Environment(os.Environ()), "HOME"); filepath.IsAbs(home) {
		h.home = settings.Account.PrivateDirectory(filepath.Clean(home))
	}
	var err error
	if s.layout, err = build(h, settings.Config.Paths, mounts); err != nil {
		return nil, fmt.Errorf("cannot restrict the file system: %w", err)
	}
	s.protectExcluded()
	s.guard = newGuard(s.layout.excluded)
	return s, nil
}

// protectExcluded keeps programs from renaming excluded files in a mount namespace of their own, see [netns.Restrictions], or warns the
// user. On gVisor, programs cannot do this, and without user namespaces, they cannot create mount namespaces either.
func (s *Sandbox) protectExcluded() {
	if len(s.layout.excluded) == 0 || s.Config.GVisor || s.Config.DisableUserNamespaces {
		return
	}
	reason := ""
	switch {
	case s.Config.AllowMountNamespaces:
		reason = "the property \"unpriv_user_ns\" is true. Remove it from the profile to prevent this"
	case !netns.CanDisableMountNamespaces():
		reason = "pallium cannot prevent this on the architecture " + runtime.GOARCH
	default:
		s.disableMountNamespaces = true
		return
	}
	s.layout.warnings = append(s.layout.warnings, fmt.Sprintf("Programs can get access to files that are excluded, such as %s. They can "+
		"change the directory and create mount namespaces, because %s.", s.layout.excluded[0], reason))
}

// programs returns the user who runs the programs, or nil if this is the real root. On gVisor, root has no power over mounts.
func (s *Sandbox) programs() *netns.User {
	switch user := s.Account.User; {
	case user != nil && user.UID != 0:
		return user
	case s.Root && !s.Config.GVisor:
		return nil
	default:
		return &netns.User{UID: os.Getuid(), GID: os.Getgid()}
	}
}

// Warnings returns messages for the user about rules that may not do what the user expects.
func (s *Sandbox) Warnings() []string { return s.layout.warnings }

// Close releases all resources after the programs have ended. It returns messages for the user about excluded files that
// have got another name meanwhile.
func (s *Sandbox) Close() []string {
	if s.guard == nil {
		return nil
	}
	return s.guard.close()
}

// build applies the rules for the file system. The additional mounts are defaults, which the profile can replace.
func build(h host, paths *config.Paths, additional []netns.Mount) (layout, error) {
	v := newView(h)
	isDefault := paths == nil || paths.Mode == config.PathModeAppend
	if paths == nil {
		paths = new(config.Paths)
	}
	// Mounts can be below links, so the files of the host come first.
	if isDefault {
		for _, path := range systemFiles {
			if err := v.add(path, rule{kind: allowed}); err != nil {
				return layout{}, err
			}
		}
		for _, link := range deviceLinks {
			v.node(link.path).link = link.text
		}
	}
	search := lookup{host: h}
	for _, directory := range h.hidden {
		hidden := search.trace(directory)
		if hidden.exists {
			if err := v.node(hidden.file).apply(rule{kind: denied}); err != nil {
				return layout{}, err
			}
		}
		v.checkHidden(directory, hidden)
	}
	if home := search.trace(h.home.Target); h.home.Target != "" && home.exists {
		v.host.home.Target = home.file
	}
	for _, list := range []struct {
		kind     kind
		patterns []string
	}{{denied, paths.Blacklist}, {allowed, paths.Whitelist}} {
		for _, pattern := range list.patterns {
			if err := v.add(pattern, rule{kind: list.kind, custom: true}); err != nil {
				return layout{}, err
			}
		}
	}
	if isDefault {
		for _, m := range newFileSystems {
			additional = append(additional, newFileSystem(m))
		}
	}
	for _, m := range additional {
		if m.Source == m.Target && v.isVisible(m.Target) {
			continue
		}
		if err := v.place(m, false); err != nil {
			return layout{}, err
		}
	}
	for _, m := range paths.Bind {
		source, err := filepath.Abs(m.Source) // Like other relative paths, it refers to the current directory of the user.
		if err != nil {
			return layout{}, err
		}
		if err := v.place(netns.Mount{Source: source, Target: m.Target}, true); err != nil {
			return layout{}, err
		}
	}
	for _, m := range paths.FSMount {
		if err := v.place(newFileSystem(m), true); err != nil {
			return layout{}, err
		}
	}
	for _, pattern := range paths.Blacklist {
		if err := v.excludeVisible(pattern); err != nil {
			return layout{}, err
		}
	}
	return v.mounts()
}

// Configure adds the restrictions to the configuration of the last namespaces.
func (s *Sandbox) Configure(c *netns.Config) {
	c.Mounts = append(c.Mounts, s.layout.mounts...)
	for path, file := range s.files {
		if c.Files == nil {
			c.Files = make(map[string]netns.File)
		}
		c.Files[path] = file
	}
	restricts := Restricts(s.Config)
	c.Restrictions = netns.Restrictions{
		NoNewPrivileges: restricts, DisableKeyrings: restricts, DisableUserNamespaces: s.Config.DisableUserNamespaces,
		DisableMountNamespaces: s.disableMountNamespaces,
	}
	c.GVisor = s.gvisor
}

// home returns the mount for the home directory of a virtual user.
func (s *Sandbox) home(ctx context.Context, user config.VirtualUser) (netns.Mount, error) {
	if !user.Temporary() {
		directory, err := prepareHome(ctx, s.Homes, user, s.Account.User)
		if err != nil {
			return netns.Mount{}, err
		}
		directory, err = filepath.EvalSymlinks(directory) // The mount must not contain links, but the path of the configuration can.
		return netns.Mount{Source: directory, Target: s.Account.Home, Original: true}, err
	}
	return s.Account.PrivateDirectory(s.Account.Home), nil
}

// Complete finishes the sandbox after the namespaces have been created with the configuration, but before the first program
// starts.
func (s *Sandbox) Complete(ctx context.Context, set *netns.Namespace) error {
	user := s.Config.VirtualUser
	if user == nil || !user.Temporary() {
		return nil
	}
	root, err := set.OpenRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	return copySkeleton(ctx, *user, transfer.Location{Root: root, Path: s.Account.Home}, s.Account.User)
}

// Start finishes the sandbox as soon as the network of the namespaces is complete. No program can start earlier.
func (s *Sandbox) Start(ctx context.Context, set *netns.Namespace) error {
	if s.gvisor == nil {
		return nil
	}
	return set.StartGuest(ctx)
}
