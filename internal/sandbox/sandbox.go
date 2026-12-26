// Package sandbox restricts the files that the programs of a session can access, and creates virtual users.
package sandbox

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/transfer"
)

// Settings are what a sandbox depends on.
type Settings struct {
	Config config.Sandbox
	// Account is the one for the programs, see [FindAccount].
	Account Account
	// Homes is the directory with the files of the virtual users.
	Homes string
	// ConfigDir is the directory with the whole configuration of pallium. The programs must not see it, because it contains
	// passwords, and the files of all virtual users.
	ConfigDir string
	// Programs replaces external programs. It comes from the global configuration.
	Programs map[string]string
}

// Sandbox describes the restrictions for the last namespaces of a session.
type Sandbox struct {
	Settings
	mounts []netns.Mount
	files  map[string]netns.File
	gvisor *gvisor.Installation // nil if the programs run on the kernel of the host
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
	var err error
	if s.mounts, err = build(host{replaced: replacedFiles, hidden: settings.ConfigDir}, settings.Config.Paths, mounts); err != nil {
		return nil, fmt.Errorf("cannot restrict the file system: %w", err)
	}
	return s, nil
}

// replacedFiles contains all files for which a session can have its own version.
var replacedFiles = []string{dns.ResolvConfPath, passwdPath, groupPath, hostnamePath}

// build applies the rules for the file system. The additional mounts are defaults, which the profile can replace.
func build(h host, paths *config.Paths, additional []netns.Mount) ([]netns.Mount, error) {
	v := newView(h)
	isDefault := paths == nil || paths.Mode == config.PathModeAppend
	if paths == nil {
		paths = new(config.Paths)
	}
	// Mounts can be below links, so the files of the host come first.
	if isDefault {
		for _, path := range systemFiles {
			if err := v.add(path, rule{kind: allowed}); err != nil {
				return nil, err
			}
		}
		for _, link := range deviceLinks {
			v.node(link.path).link = link.text
		}
	}
	if h.hidden != "" {
		if directory, _ := h.trace(h.hidden); directory != "" {
			if err := v.node(directory).apply(rule{kind: denied}); err != nil {
				return nil, err
			}
		}
	}
	for _, list := range []struct {
		kind     kind
		patterns []string
	}{{denied, paths.Blacklist}, {allowed, paths.Whitelist}} {
		for _, pattern := range list.patterns {
			if err := v.add(pattern, rule{kind: list.kind, custom: true}); err != nil {
				return nil, err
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
			return nil, err
		}
	}
	for _, m := range paths.Bind {
		source, err := filepath.Abs(m.Source) // Like other relative paths, it refers to the current directory of the user.
		if err != nil {
			return nil, err
		}
		if err := v.place(netns.Mount{Source: source, Target: m.Target}, true); err != nil {
			return nil, err
		}
	}
	for _, m := range paths.FSMount {
		if err := v.place(newFileSystem(m), true); err != nil {
			return nil, err
		}
	}
	return v.mounts(), nil
}

// Configure adds the restrictions to the configuration of the last namespaces.
func (s *Sandbox) Configure(c *netns.Config) {
	c.Mounts = append(c.Mounts, s.mounts...)
	for path, file := range s.files {
		if c.Files == nil {
			c.Files = make(map[string]netns.File)
		}
		c.Files[path] = file
	}
	restricts := Restricts(s.Config)
	c.Restrictions = netns.Restrictions{
		NoNewPrivileges: restricts, DisableKeyrings: restricts, DisableUserNamespaces: s.Config.DisableUserNamespaces,
	}
	c.GVisor = s.gvisor
}

// home returns the mount for the home directory of a virtual user.
func (s *Sandbox) home(ctx context.Context, user config.VirtualUser) (netns.Mount, error) {
	if !user.Temporary() {
		directory, err := prepareHome(ctx, s.Homes, user, s.owner())
		return netns.Mount{Source: directory, Target: s.Account.Home, Original: true}, err
	}
	options := map[string]string{"mode": "0700"}
	if owner := s.owner(); owner != nil {
		options["uid"], options["gid"] = strconv.Itoa(owner.UID), strconv.Itoa(owner.GID)
	}
	return netns.Mount{
		Source: "pallium", Target: s.Account.Home, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV, Options: options,
	}, nil
}

// owner returns the user to whom the home directory belongs if this is another one than the current user.
func (s *Sandbox) owner() *security.User {
	if s.Account.User == nil {
		return nil
	}
	return &security.User{UID: s.Account.User.UID, GID: s.Account.User.GID}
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
	return copySkeleton(ctx, *user, transfer.Location{Root: root, Path: s.Account.Home}, s.owner())
}

// Start finishes the sandbox as soon as the network of the namespaces is complete. No program can start earlier.
func (s *Sandbox) Start(ctx context.Context, set *netns.Namespace) error {
	if s.gvisor == nil {
		return nil
	}
	return set.StartGuest(ctx)
}

// sortedCopy returns the elements of a list without duplicates.
func sortedCopy(list []int) []int { return slices.Compact(slices.Sorted(slices.Values(list))) }
