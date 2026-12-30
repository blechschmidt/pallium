package sandbox

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
)

// The possible results of look, apart from the path of a file of the host, the type of a file system, and an arrow with the
// text of a symbolic link.
const (
	missing   = "missing"
	directory = "directory" // that exists only because of something in it
	covered   = "denied"
	endless   = "too many links"
)

// look returns what programs see at a path after the given mounts. It follows the symbolic links on the way, but not the last
// one.
func look(h host, mounts []netns.Mount, name string) string { return follow(h, mounts, name, 1) }

// open is like look, but it also follows the last link.
func open(h host, mounts []netns.Mount, name string) string { return follow(h, mounts, name, 0) }

// follow follows the symbolic links in a path, except for the given number of names at the end.
func follow(h host, mounts []netns.Mount, name string, except int) string {
	names := splitPath(name)
	where := "/"
	for links := 0; len(names) > except; {
		next := path.Join(where, names[0])
		names = names[1:]
		text, isLink := strings.CutPrefix(lookAt(h, mounts, next), arrow)
		if !isLink {
			where = next
			continue
		}
		if links++; links > maxLinks {
			return endless
		}
		if path.IsAbs(text) {
			where = "/"
		}
		names = append(splitPath(text), names...)
	}
	return lookAt(h, mounts, path.Join(append([]string{where}, names...)...))
}

func lookAt(h host, mounts []netns.Mount, name string) string {
	result := missing
	for _, m := range mounts { // The last one covers the others.
		rest, isBelow := strings.CutPrefix(strings.TrimSuffix(name, "/"), strings.TrimSuffix(m.Target, "/"))
		isBelow = isBelow && (rest == "" || rest[0] == '/')
		switch {
		case !isBelow && strings.HasPrefix(m.Target, name+"/") && result == missing && !m.Deny:
			result = directory
		case !isBelow:
		case isBind(m):
			result = missing
			search := lookup{host: h}
			if text, exists := search.readLink(path.Join(m.Source, rest)); text != "" {
				result = arrow + text
			} else if exists {
				result = path.Join(m.Source, rest)
			}
		case rest != "":
			result = missing
		case m.Link:
			result = arrow + m.Source
		case m.Deny:
			if result != missing {
				result = covered
			}
		default:
			result = m.Type
		}
	}
	return result
}

// checkMounts makes sure that every mount is possible and necessary, except for those that the profile demands.
func checkMounts(t *testing.T, h host, mounts []netns.Mount, demanded ...config.BindMount) {
	t.Helper()
	for i, m := range mounts {
		before := lookAt(h, mounts[:i], m.Target)
		switch {
		case m.Link && before != missing && before != directory:
			t.Errorf("%v: this would fail, because programs already see %q there", m, before)
		case isBind(m) && before == m.Source && !slices.ContainsFunc(demanded, func(bind config.BindMount) bool { return bind.Target == m.Target }) &&
			!(h.canChange(path.Dir(m.Source)) && slices.ContainsFunc(mounts[i+1:], func(other netns.Mount) bool { return strings.HasPrefix(other.Target, m.Target+"/") })) &&
			!(m.Source == "/etc" && mounts[i-1].Source == "/"): // It makes the directory read-only.
			t.Errorf("%v: this has no effect", m)
		case m.Deny && before == missing && !isForeign(mounts[:i], m.Target):
			t.Errorf("%v: there is nothing to hide", m)
		case m.Exact == (isBind(m) && inProc(m.Source)) && !(m.Deny && (isForeign(mounts[:i], m.Target) || inProc(m.Target))):
			t.Errorf("%v: Exact is %v", m, m.Exact)
		case m.ReadOnly != (isBind(m) && isInside(m.Source, "/etc") && !m.Original || m.Options["mode"] == "0755"):
			t.Errorf("%v: ReadOnly is %v", m, m.ReadOnly)
		}
		if isBind(m) && m.Exact {
			source := (&lookup{host: h}).trace(m.Source)
			if len(source.links) > 0 || !source.exists && !strings.HasPrefix(m.Source, "/homes/") {
				t.Errorf("%v: the path of the source is not the real one, because of the links %v", m, source.links)
			}
		}
		if link := linkBefore(h, mounts[:i], m.Target); link != "" && !isForeign(mounts[:i], link) {
			t.Errorf("%v: %s is a link", m, link)
		}
	}
}

// linkBefore returns the first symbolic link on the way to a path, if there is one.
func linkBefore(h host, mounts []netns.Mount, name string) (link string) {
	for name = path.Dir(name); name != "/"; name = path.Dir(name) {
		if strings.HasPrefix(lookAt(h, mounts, name), arrow) {
			link = name
		}
	}
	return link
}

// isForeign says whether programs see something from another directory or a new file system at a path. The rules do not depend on what
// is there. The directories that only contain other mounts are read-only.
func isForeign(mounts []netns.Mount, name string) bool {
	return slices.ContainsFunc(mounts, func(m netns.Mount) bool {
		return isInside(name, m.Target) && (isBind(m) && m.Source != m.Target || m.Type != "" && !m.ReadOnly)
	})
}

// typicalHost returns a host with the files that matter for the default rules.
func typicalHost(t *testing.T) host {
	t.Helper()
	h := newHost(t,
		"/usr/bin/ls", "/usr/lib/libc.so", "/usr/lib64/ld.so", "/usr/share/doc/README", "/usr/local/bin/tool", "/usr/local/doc -> ../share/doc", "/usr/sbin/ip",
		"/bin -> usr/bin", "/sbin -> usr/sbin", "/lib -> usr/lib", "/lib64 -> usr/lib64",
		"/etc/ssl/key", "/etc/hosts", "/etc/passwd", "/etc/resolv.conf -> ../run/resolv.conf", "/etc/mtab -> /proc/self/mounts",
		"/etc/pallium/profiles/x.json", "/etc/pallium/virtuser/jane/",
		"/home/john/.ssh/id", "/home/john/project/code", "/home/john/project/.secret", "/home/john/project/config/app", "/home/john/project/config/secret/key",
		"/home/john/project/ssh -> ../.ssh", "/home/john/project/data -> config", "/home/john/apps -> ../../opt", "/root/.profile", "/opt/app/run", "/.hidden",
		"/var/log/syslog", "/var/cache/pallium/tor/tor", "/var/cache/other", "/var/tmp/file", "/var/run -> ../run", "/var/lock -> ../run/lock", "/run/user/1000/bus", "/run/lock/", "/tmp/file", "/tmp/share -> ../home/john",
		"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/sda", "/dev/video0", "/dev/video1",
		"/srv/why?", "/srv/reason", "/dev/ptmx", "/dev/fd -> /proc/self/fd", "/dev/pts/0", "/dev/shm/file", "/sys/kernel/x", "/proc/kcore", "/proc/sys/x", "/proc/1/environ", "/proc/self -> 1", "/proc/mounts -> self/mounts",
	)
	h.replaced, h.hidden = []string{"/etc/resolv.conf", "/etc/passwd"}, []string{"/etc/pallium", "/var/cache/pallium"}
	h.programs = &netns.User{UID: os.Getuid() + 1, GID: os.Getgid() + 1}
	h.home = Account{}.PrivateDirectory("/home/john")
	return h
}

// open lets the programs change some directories of the host, and everything in them.
func (h host) open(t *testing.T, directories ...string) {
	t.Helper()
	for _, directory := range directories {
		err := filepath.WalkDir(h.root+directory, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.IsDir() {
				err = os.Chmod(path, 0o777)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestPathRules(t *testing.T) {
	for group, tests := range map[string]map[string]struct {
		paths      *config.Paths
		additional []netns.Mount
		files      []string          // additional ones of the host
		changeable []string          // directories that the programs can change
		see        map[string]string // what programs see at a path
		mounts     []string          // sources of mounts that have no visible effect
		excluded   []string          // what has to be watched
	}{
		"defaults": {
			"only defaults": {see: map[string]string{
				"/":        "tmpfs",
				"/usr":     "/usr",
				"/bin":     arrow + "usr/bin",
				"/bin/ls":  "/usr/bin/ls",
				"/sbin/ip": "/usr/sbin/ip",
				"/lib":     arrow + "usr/lib", "/lib64/ld.so": "/usr/lib64/ld.so", "/lib32": missing,
				"/usr/share/doc": "/usr/share/doc", "/usr/local/bin/tool": "/usr/local/bin/tool",
				"/etc": "/etc", "/etc/ssl/key": "/etc/ssl/key", "/etc/resolv.conf": "/etc/resolv.conf", "/etc/passwd": "/etc/passwd",

				"/home": missing, "/home/john": missing, "/root": missing, "/opt": missing, "/.hidden": missing,

				"/tmp": "tmpfs", "/tmp/file": missing, "/run": "tmpfs", "/run/user": missing, "/run/lock": missing, "/sys": "sysfs",
				"/var": directory, "/var/tmp": "tmpfs", "/var/tmp/file": missing, "/var/log": missing, "/var/run": missing,

				"/dev": directory, "/dev/null": "/dev/null", "/dev/zero": "/dev/zero", "/dev/full": "/dev/full",
				"/dev/random": "/dev/random", "/dev/urandom": "/dev/urandom", "/dev/tty": "/dev/tty", "/dev/sda": missing,
				"/dev/video0": missing, "/dev/fd": arrow + "/proc/self/fd", "/dev/stdin": arrow + "/proc/self/fd/0",
				"/dev/stdout": arrow + "/proc/self/fd/1", "/dev/stderr": arrow + "/proc/self/fd/2", "/dev/ptmx": arrow + "pts/ptmx",
				"/dev/pts": "devpts", "/dev/pts/0": missing, "/dev/shm": "tmpfs", "/dev/shm/file": missing, "/dev/mqueue": "mqueue",
			}},
			"empty property": {
				paths: &config.Paths{Mode: config.PathModeAppend},
				see:   map[string]string{"/usr": "/usr", "/tmp": "tmpfs", "/home": missing},
			},
			"virtual user": {
				additional: []netns.Mount{
					{Source: "/homes/jane", Target: "/home/jane"}, {Source: "/etc/passwd", Target: "/etc/passwd"},
				},
				see: map[string]string{"/home": directory, "/home/jane": missing /* on this host */, "/home/john": missing, "/etc/passwd": "/etc/passwd"},
			},
		},
		"append": {
			"whitelist": {
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project", "/dev/video*", "/missing", "/opt/*/run"}},
				see: map[string]string{
					"/usr": "/usr", "/home": directory, "/home/john": "tmpfs", "/home/john/.ssh": missing,
					"/home/john/project/code": "/home/john/project/code", "/dev/video0": "/dev/video0", "/dev/video1": "/dev/video1",
					"/dev/sda": missing, "/missing": missing, "/opt/app/run": "/opt/app/run",
				},
			},
			"blacklist": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/usr/share", "/etc/ssl/", "/etc/hosts", "/tmp", "/home", "/missing"}},
				see: map[string]string{
					"/usr": "/usr", "/usr/share": covered, "/usr/share/doc": missing, "/usr/bin/ls": "/usr/bin/ls", "/etc": "/etc",
					"/etc/ssl": covered, "/etc/hosts": covered, "/tmp": missing, "/var/tmp": "tmpfs", "/home": missing, "/missing": missing,
				},
			},
			"in excluded directory": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/usr/share", "/home/john/project/.secret"}, Whitelist: []string{"/usr/share/doc", "/home/john/project"}},
				see: map[string]string{
					"/usr/share": "tmpfs", "/usr/share/doc/README": "/usr/share/doc/README", "/home/john/project/.secret": covered,
					"/home/john/project/code": "/home/john/project/code",
				},
			},
			"place of new file system": {
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/tmp", "/run/user/*/bus", "/dev/shm/file"}},
				see: map[string]string{
					"/tmp": "/tmp", "/tmp/file": "/tmp/file", "/run": "tmpfs", "/run/user/1000/bus": "/run/user/1000/bus", "/run/lock": missing,
					"/dev/shm": "tmpfs", "/dev/shm/file": "/dev/shm/file",
				},
			},
			"bind": {
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{
					{Target: "/data", Source: "/opt/app"}, {Target: "/a/b/c", Source: "/home/john/project"}, {Target: "/etc/ssl", Source: "/opt"},
					{Target: "/tmp/run", Source: "/opt/app/run"}, {Target: "/etc/hosts", Source: "/root/.profile"},
				}},
				see: map[string]string{
					"/data/run": "/opt/app/run", "/a/b": directory, "/a/b/c/code": "/home/john/project/code", "/etc/ssl/key": missing,
					"/etc/ssl/app/run": "/opt/app/run", "/tmp/run": "/opt/app/run", "/opt": missing, "/etc/hosts": "/root/.profile",
					"/etc/passwd": "/etc/passwd",
				},
			},
			"fsmount": {
				paths: &config.Paths{Mode: config.PathModeAppend, FSMount: []config.FSMount{{Target: "/opt", Type: "tmpfs"}, {Target: "/sys", Type: "tmpfs"}}},
				see:   map[string]string{"/opt": "tmpfs", "/opt/app": missing, "/sys": "tmpfs"},
			},
			"home of virtual user": {
				additional: []netns.Mount{{Source: "/root", Target: "/home/jane"}},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project"}, Bind: []config.BindMount{{Target: "/home/jane/app", Source: "/opt/app"}},
				},
				see: map[string]string{
					"/home/jane": "/root", "/home/jane/.profile": "/root/.profile", "/home/jane/app/run": "/opt/app/run",
					"/home/john/project": "/home/john/project",
				},
			},
			"another home": {
				additional: []netns.Mount{{Source: "/root", Target: "/home/jane"}},
				paths:      &config.Paths{Mode: config.PathModeAppend, FSMount: []config.FSMount{{Target: "/home/jane", Type: "tmpfs"}}},
				see:        map[string]string{"/home/jane": "tmpfs", "/home/jane/.profile": missing},
			},
		},
		"base": {
			"nothing": {
				paths: &config.Paths{Mode: config.PathModeBase},
				see:   map[string]string{"/": "tmpfs", "/usr": missing, "/etc": missing, "/tmp": missing, "/dev": missing, "/home": missing},
			},
			"minimal": {
				paths: &config.Paths{Mode: config.PathModeBase, Blacklist: []string{"/"}, Whitelist: []string{"/usr", "/bin", "/lib64", "/lib", "/dev/null"}},
				see: map[string]string{
					"/": "tmpfs", "/bin/ls": "/usr/bin/ls", "/dev/null": "/dev/null", "/dev/zero": missing, "/dev/pts": missing, "/tmp": missing,
					"/etc": missing,
				},
			},
			"everything except": {
				paths: &config.Paths{Mode: config.PathModeBase, Blacklist: []string{"/tmp", "/home/*/.ssh"}, Whitelist: []string{"/*"}},
				see: map[string]string{
					"/tmp": missing, "/usr": "/usr", "/bin": arrow + "usr/bin", "/home/john/project": "/home/john/project", "/home/john/.ssh": covered,
					"/var/log/syslog": "/var/log/syslog", "/.hidden": missing, "/run/user/1000/bus": "/run/user/1000/bus", "/dev/sda": "/dev/sda",
				},
			},
			"virtual user": {
				additional: []netns.Mount{{Source: "/root", Target: "/home/jane"}, {Source: "/etc/passwd", Target: "/etc/passwd"}},
				paths:      &config.Paths{Mode: config.PathModeBase, Whitelist: []string{"/usr"}},
				see: map[string]string{
					"/home/jane/.profile": "/root/.profile", "/etc": directory, "/etc/passwd": "/etc/passwd", "/etc/hosts": missing,
				},
			},
		},
		"precedence": {
			"path before pattern": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/dev/video*", "/opt/app"}, Whitelist: []string{"/dev/video1", "/opt/*"}},
				see:   map[string]string{"/dev/video0": missing, "/dev/video1": "/dev/video1", "/opt/app": missing},
			},
			"default before pattern": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/usr/*", "/dev/*"}},
				see: map[string]string{
					// On this host, /bin is in /usr.
					"/usr/bin/ls": "/usr/bin/ls", "/usr/lib": "/usr/lib", "/usr/lib64": "/usr/lib64", "/usr/share": "/usr/share",
					"/usr/local": covered, "/dev/null": "/dev/null", "/dev/pts": "devpts", "/dev/fd": arrow + "/proc/self/fd",
				},
			},
			"path before default": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/usr/lib", "/dev/null", "/dev/fd", "/dev/shm", "/dev/ptmx"}, Whitelist: []string{"/sys"},
				},
				see: map[string]string{
					"/usr/lib": covered, "/dev/null": missing, "/dev/zero": "/dev/zero", "/dev/shm": missing, "/sys/kernel/x": "/sys/kernel/x",
				},
			},
			"path before contradictory patterns": { // The order does not matter.
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/dev/video*", "/srv/r*", "/dev/video1"},
					Blacklist: []string{"/dev/*1", "/srv/*n", "/dev/video0", "/dev/*0"}, FSMount: []config.FSMount{{Target: "/srv/reason", Type: "tmpfs"}},
				},
				see: map[string]string{"/dev/video0": missing, "/dev/video1": "/dev/video1", "/srv/reason": "tmpfs"},
			},
			"path that looks like a pattern": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/srv/why?"}, Whitelist: []string{"/srv/*"}},
				see:   map[string]string{"/srv/why?": missing, "/srv/reason": "/srv/reason"},
			},
			"mounts before files": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/opt", Source: "/home/john"}, {Target: "/opt", Source: "/root"}},
					FSMount: []config.FSMount{{Target: "/etc", Type: "tmpfs"}},
				},
				see: map[string]string{"/opt/.profile": "/root/.profile", "/etc": "tmpfs", "/etc/hosts": missing},
			},
			"below": { // The longest path decides, regardless of the order.
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project/code", "/home"}, Blacklist: []string{"/home/john/project", "/home/john/.ssh"},
				},
				see: map[string]string{
					"/home/john": "/home/john", "/home/john/project": "tmpfs", "/home/john/project/code": "/home/john/project/code",
					"/home/john/project/.secret": missing, "/home/john/.ssh": covered,
				},
			},
		},
		"links": {
			"excluded through link": { // The other path would lead to the same files otherwise.
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/bin", "/lib/libc.so"}},
				see:   map[string]string{"/bin": arrow + "usr/bin", "/usr/bin": covered, "/usr/lib/libc.so": covered, "/usr/lib": "/usr/lib"},
			},
			"excluded below link": { // The link does not become visible because of this.
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/run/user"}, Blacklist: []string{"/var/run/user/1000"}},
				see:   map[string]string{"/run/user": "/run/user", "/run/user/1000": covered, "/var/run": missing},
			},
			"permitted through link": {
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/var/run/user/1000/bus", "/var/lock"}},
				see: map[string]string{
					"/var/run": arrow + "../run", "/run/user/1000/bus": "/run/user/1000/bus", "/var/run/user/1000/bus": "/run/user/1000/bus",
					"/var/lock": arrow + "../run/lock", "/run/lock": "/run/lock",
				},
			},
			"permitted through visible link": { // The link itself is part of a directory of the host.
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/usr/local/doc/README"}},
				see:   map[string]string{"/usr/local/doc": arrow + "../share/doc", "/usr/local/doc/README": "/usr/share/doc/README"},
			},
			"into proc": {
				paths: &config.Paths{Mode: config.PathModeBase, Whitelist: []string{"/etc/mtab"}},
				see:   map[string]string{"/etc": directory, "/etc/mtab": arrow + "/proc/self/mounts"},
			},
			"mount below link": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/bin/app", Source: "/opt/app"}, {Target: "/dev/fd", Source: "/opt/app"}},
				},
				see: map[string]string{"/bin": arrow + "usr/bin", "/usr/bin/app/run": "/opt/app/run", "/dev/fd/run": "/opt/app/run"},
			},
			"mount below visible link": {
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/usr/local/doc/app", Source: "/opt/app"}}},
				see: map[string]string{
					"/usr/local/doc": arrow + "../share/doc", "/usr/local/doc/app/run": "/opt/app/run", "/usr/share/doc/app/run": "/opt/app/run",
				},
			},
			"mount below hidden link": { // Programs cannot see the link, so the path does not lead anywhere else.
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/var/run/app", Source: "/opt/app"}}},
				see:   map[string]string{"/var/run": directory, "/var/run/app/run": "/opt/app/run", "/run/app": missing},
			},
			"mount in place of link": { // Otherwise, a file of the host would change its content for all other paths, too.
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/bin", Source: "/opt/app"}}},
				see:   map[string]string{"/bin/run": "/opt/app/run", "/usr/bin/ls": "/usr/bin/ls"},
			},
			"mount at visible link": {
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/usr/local/doc", Source: "/home/john/apps/app"}}},
				see:   map[string]string{"/usr/local/doc": arrow + "../share/doc", "/usr/local/doc/run": "/opt/app/run", "/usr/share/doc/run": "/opt/app/run"},
			},
			"in new file system": { // Only the permitted part of the directory to which the link leads is available.
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/tmp/share/project/config", "/home/john/apps/app/run"}, FSMount: []config.FSMount{{Target: "/home/john", Type: "tmpfs"}},
				},
				see: map[string]string{
					"/tmp": "tmpfs", "/tmp/share": arrow + "../home/john", "/tmp/share/project/config/app": "/home/john/project/config/app", "/tmp/share/project/code": missing,
					"/home/john": "tmpfs", "/home/john/.ssh": missing, "/home/john/apps": arrow + "../../opt", "/home/john/apps/app/run": "/opt/app/run", "/opt/app": directory,
				},
			},
			"in another directory": { // It is a directory of the host, which should not change.
				additional: []netns.Mount{{Source: "/root", Target: "/home/john"}},
				paths:      &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/home/john/apps/app"}},
				see:        map[string]string{"/home/john/.profile": "/root/.profile", "/home/john/apps": missing, "/opt/app/run": "/opt/app/run"},
			},
			"replaced file": {
				paths: &config.Paths{Mode: config.PathModeBase, Whitelist: []string{"/etc/resolv.conf"}},
				see:   map[string]string{"/etc/resolv.conf": "/etc/resolv.conf", "/run": missing, "/etc/hosts": missing},
			},
		},
		"configuration of pallium": { // It contains passwords, and the files of all virtual users.
			"defaults": {see: map[string]string{"/etc/pallium": covered, "/etc/pallium/virtuser/jane": missing, "/etc/hosts": "/etc/hosts"}},
			"base mode": {
				paths: &config.Paths{Mode: config.PathModeBase, Whitelist: []string{"/etc", "/etc/*"}},
				see:   map[string]string{"/etc/pallium": covered, "/etc/pallium/profiles/x.json": missing, "/etc/hosts": "/etc/hosts"},
			},
			"below": {
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/etc/pallium/profiles"}},
				see:   map[string]string{"/etc/pallium/profiles/x.json": "/etc/pallium/profiles/x.json", "/etc/pallium/virtuser": missing},
			},
			"permitted": {
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/etc/pallium"}},
				see:   map[string]string{"/etc/pallium/virtuser/jane": "/etc/pallium/virtuser/jane"},
			},
			"same path": {
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/etc", Source: "/etc"}}},
				see:   map[string]string{"/etc/pallium": covered, "/etc/hosts": "/etc/hosts"},
			},
			"another path": {
				paths:  &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/data", Source: "/etc"}, {Target: "/all", Source: "/"}}},
				see:    map[string]string{"/data/pallium": covered, "/data/hosts": "/etc/hosts", "/all/etc/pallium": covered, "/all/etc/hosts": "/etc/hosts"},
				mounts: []string{"/etc"}, // This one is read-only, because the directory belongs to the session.
			},
			"replaced in another path": { // Then, this is another directory, which programs can change.
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/all", Source: "/"}, {Target: "/all/etc", Source: "/opt/app"}}},
				see:   map[string]string{"/all/etc/run": "/opt/app/run", "/all/etc/hosts": missing, "/all/usr/bin/ls": "/usr/bin/ls"},
			},
			"cache": { // It contains programs that pallium starts without a sandbox.
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/var"}},
				see:   map[string]string{"/var/cache/pallium": covered, "/var/cache/other": "/var/cache/other"},
			},
			"another directory": { // It can contain something with the same name, to which the rule does not apply.
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/etc", Source: "/opt"}, {Target: "/etc/pallium", Source: "/opt/app"}}},
				see:   map[string]string{"/etc/pallium/run": "/opt/app/run", "/etc/app/run": "/opt/app/run"},
			},
			"mount in its place": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/var/cache/pallium", Source: "/opt/app"}, {Target: "/data", Source: "/var/cache"}},
				},
				see: map[string]string{"/var/cache/pallium/run": "/opt/app/run", "/data/pallium": covered, "/data/other": "/var/cache/other"},
			},
			"mount": {
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/data", Source: "/etc/pallium"}}},
				see:   map[string]string{"/data/profiles/x.json": "/etc/pallium/profiles/x.json", "/etc/pallium": covered},
			},
		},
		"excluded files at a second path": {
			"bind": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/home/john/.ssh", "/home/john/project/.sec*"}, Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}},
				},
				see: map[string]string{
					"/data/.ssh": covered, "/data/.ssh/id": missing, "/data/project/.secret": covered, "/data/project/code": "/home/john/project/code", "/home": missing,
				},
			},
			"permitted parts": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/home/john/project"}, Whitelist: []string{"/home/john/project/config/secret", "/home/john"},
					Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}},
				},
				see: map[string]string{
					"/data/.ssh/id": "/home/john/.ssh/id", "/data/project": "tmpfs", "/data/project/code": missing, "/data/project/ssh": missing,
					"/data/project/config": directory, "/data/project/config/app": missing, "/data/project/config/secret/key": "/home/john/project/config/secret/key",
				},
			},
			"only this directory": { // The user has asked for exactly this.
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/home/john/.ssh", "/home/john/project"},
					Bind: []config.BindMount{{Target: "/ssh", Source: "/home/john/.ssh"}, {Target: "/config", Source: "/home/john/project/config"}},
				},
				see: map[string]string{"/ssh/id": "/home/john/.ssh/id", "/config/app": "/home/john/project/config/app"},
			},
			"mount in place": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/home/john/.ssh"},
					Bind:    []config.BindMount{{Target: "/data", Source: "/home/john"}, {Target: "/data/.ssh", Source: "/opt/app"}},
					FSMount: []config.FSMount{{Target: "/data/project/config", Type: "tmpfs"}},
				},
				see: map[string]string{
					"/data/.ssh/run": "/opt/app/run", "/data/.ssh/id": missing, "/data/project/config": "tmpfs", "/data/project/code": "/home/john/project/code",
				},
			},
			"path in the sandbox": { // The user excludes what programs see there, although the host has it at another path.
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project"}, Blacklist: []string{"/data/.ssh", "/data/project/.sec*", "/data/missing"},
					Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}},
				},
				see: map[string]string{
					"/data/.ssh": covered, "/data/project/.secret": covered, "/data/project/code": "/home/john/project/code", "/home/john/project/.secret": covered,
				},
			},
			"path in the sandbox and on the host": {
				files: []string{"/data/.ssh/other"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/.ssh"},
					Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}, {Target: "/x", Source: "/home/john"}, {Target: "/y", Source: "/data"}},
				},
				see: map[string]string{"/data/.ssh": covered, "/x/.ssh": covered, "/y/.ssh": covered},
			},
			"pattern for the home of a virtual user": { // The directory does not exist on the host.
				additional: []netns.Mount{{Source: "/home/john", Target: "/home/jane"}},
				paths:      &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/ja*/.ssh"}},
				see:        map[string]string{"/home/jane/.ssh": covered, "/home/jane/project": "/home/john/project"},
			},
			"pattern for any directory": { // It does not follow links, not even those in the path of another rule.
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/**/run"}, Whitelist: []string{"/home/john", "/home/john/apps/app"}},
				see:   map[string]string{"/home/john/apps": arrow + "../../opt", "/opt/app/run": "/opt/app/run"},
			},
			"home of virtual user": {
				additional: []netns.Mount{{Source: "/home/john", Target: "/home/jane"}},
				paths:      &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/jane/.ssh/", "/**/secret"}},
				see: map[string]string{
					"/home/jane/.ssh": covered, "/home/jane/project/config/secret": covered, "/home/jane/project/config/app": "/home/john/project/config/app",
				},
			},
			"instead of the home": { // For the same path, the profile takes precedence.
				additional: []netns.Mount{{Source: "/home/john", Target: "/home/jane"}},
				paths:      &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/jane"}},
				see:        map[string]string{"/home/jane": missing, "/home": missing},
			},
			"pattern for a mount": { // The path in the other rule takes precedence.
				additional: []netns.Mount{{Source: "/home/john", Target: "/home/jane"}},
				paths:      &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/*", "/dat?/**"}, Bind: []config.BindMount{{Target: "/data", Source: "/opt"}}},
				see:        map[string]string{"/home/jane/.ssh/id": "/home/john/.ssh/id", "/data/app/run": "/opt/app/run"},
			},
			"path below a link": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/bin/app/run", "/lib/app/r*"},
					Bind: []config.BindMount{{Target: "/bin/app", Source: "/opt/app"}, {Target: "/usr/lib/app", Source: "/opt/app"}},
				},
				see: map[string]string{"/bin/app/run": covered, "/usr/lib/app/run": covered, "/usr/bin/ls": "/usr/bin/ls"},
			},
			"path in the innermost mount": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/project/config/app", "/data/project/code", "/data/.ssh/id"},
					Bind:    []config.BindMount{{Target: "/data", Source: "/home/john"}, {Target: "/data/project/config", Source: "/srv"}, {Target: "/other", Source: "/home/john"}},
					FSMount: []config.FSMount{{Target: "/data/.ssh", Type: "tmpfs"}},
				},
				see: map[string]string{
					"/other/project/config/app": "/home/john/project/config/app", "/other/project/code": covered, "/data/project/code": covered, "/other/.ssh/id": "/home/john/.ssh/id",
				},
			},
			"replaced directory": { // This is not a reason to hide the original one elsewhere.
				paths: &config.Paths{
					Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}},
					FSMount: []config.FSMount{{Target: "/home/john/project", Type: "tmpfs"}},
				},
				see: map[string]string{"/data/project/code": "/home/john/project/code", "/home/john/project": "tmpfs"},
			},
			"directory with a default file system in its place": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/host/run", "/host/*", "/v*/tmp"}, Bind: []config.BindMount{{Target: "/host", Source: "/"}}},
				see: map[string]string{
					"/host/run": covered, "/host/tmp": covered, "/host/var": covered, "/host/home": covered, "/run": "tmpfs", "/tmp": "tmpfs", "/var/tmp": "tmpfs",
					"/host/usr/bin/ls": "/usr/bin/ls", // The path in the default rules takes precedence over a pattern.
				},
				mounts: []string{"/etc"},
			},
			"pattern on the host for a default file system": {
				paths:  &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/r*", "/var/t*"}, Bind: []config.BindMount{{Target: "/host", Source: "/"}}},
				see:    map[string]string{"/host/run": covered, "/host/var/tmp": covered, "/host/var/log": "/var/log", "/run": "tmpfs", "/var/tmp": "tmpfs"},
				mounts: []string{"/etc"},
			},
			"file with a mount in its place": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/home/john/project/.sec*", "/data/project/config"},
					Bind:    []config.BindMount{{Target: "/data", Source: "/home/john"}, {Target: "/home/john/project/.secret", Source: "/srv/reason"}},
					FSMount: []config.FSMount{{Target: "/home/john/project/config", Type: "tmpfs"}},
				},
				see: map[string]string{
					"/data/project/.secret": covered, "/home/john/project/.secret": "/srv/reason", "/data/project/config": covered, "/home/john/project/config": "tmpfs",
				},
			},
			"file in a directory with a mount in its place": { // The rule is not about the new directory.
				files: []string{"/srv/home/.ssh/id", "/srv/home/project/.secret"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/.ssh", "/data/project/.sec*", "/home/john/project/.secret"},
					Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}, {Target: "/home/john", Source: "/srv/home"}},
				},
				see: map[string]string{
					"/data/.ssh": covered, "/home/john/.ssh/id": "/srv/home/.ssh/id", "/data/project/.secret": covered, "/home/john/project/.secret": covered,
				},
			},
			"mounted at its own path": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/.ssh"},
					Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}, {Target: "/home/john", Source: "/home/john"}},
				},
				see: map[string]string{"/data/.ssh": covered, "/home/john/.ssh": covered, "/home/john/project": "/home/john/project"},
			},
		},
		"excluded links": { // They can lead to another file in the sandbox than on the host.
			"in a mount": {
				files: []string{"/srv/private -> /data/hidden", "/srv/hidden/key", "/srv/directory/above -> /data"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/private", "/data/directory/above/reason"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}},
				},
				see: map[string]string{"/data/private": arrow + "/data/hidden", "/data/hidden": covered, "/data/reason": covered, "/data/why?": "/srv/why?"},
			},
			"another file on the host": {
				files: []string{"/srv/private -> /data/hidden", "/srv/hidden/key", "/data/hidden/other"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/private/key"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}, {Target: "/x", Source: "/data"}},
				},
				see: map[string]string{"/data/hidden/key": covered, "/x/hidden/other": "/data/hidden/other"},
			},
			"in the home of a virtual user": {
				files:      []string{"/homes/jane/.ssh -> /home/jane/.hidden", "/homes/jane/.hidden/key"},
				additional: []netns.Mount{{Source: "/homes/jane", Target: "/home/jane", Original: true}},
				paths:      &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/jane/.ssh"}, Bind: []config.BindMount{{Target: "/data", Source: "/homes/jane"}}},
				see:        map[string]string{"/home/jane/.hidden": covered, "/data/.hidden": covered},
			},
			"from one mount to another": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/apps/reason"}, Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}, {Target: "/opt", Source: "/srv"}},
				},
				see: map[string]string{"/data/apps": arrow + "../../opt", "/opt/reason": covered},
			},
			"from a permitted directory to a mount": {
				files: []string{"/opt/app/keys -> /data/.ssh"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/opt/app"}, Blacklist: []string{"/opt/app/keys/id"}, Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}},
				},
				see: map[string]string{"/opt/app/run": "/opt/app/run", "/data/.ssh": "/home/john/.ssh", "/data/.ssh/id": covered},
			},
			"from a mount to a permitted directory": {
				files: []string{"/srv/project -> /home/john/project"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project/config"}, Blacklist: []string{"/data/project/config/app"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}},
				},
				see: map[string]string{"/data/project/config/secret": "/home/john/project/config/secret", "/home/john/project/config/app": covered},
			},
			"permitted link to a mount": { // Without the mount, it would lead nowhere.
				files: []string{"/opt/keys -> /data/.ssh"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/opt/keys"}, Blacklist: []string{"/opt/keys"}, Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}},
				},
				see: map[string]string{"/opt/keys": arrow + "/data/.ssh", "/data/.ssh": covered, "/data/project": "/home/john/project"},
			},
			"pattern": {
				files: []string{"/srv/links/a.key -> /data/a", "/srv/links/b.key -> /data/missing", "/srv/links/more -> /data/directory", "/srv/directory/c.key", "/srv/a"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/links/*.key", "/data/links/*/*.key"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}},
				},
				see: map[string]string{"/data/a": covered, "/data/directory/c.key": covered, "/data/reason": "/srv/reason"},
			},
			"through the place of a mount": { // The directory does not exist yet.
				files: []string{"/srv/link -> new/app"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/link/run"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}, {Target: "/data/new/app", Source: "/opt/app"}},
				},
				see: map[string]string{"/data/new": directory, "/data/new/app": "/opt/app", "/data/new/app/run": covered},
			},
			"link that leads nowhere in the sandbox": { // On the host, it leads to a file that is available at another path.
				files: []string{"/srv/run -> /run", "/srv/bus -> /srv/run/user/1000/bus", "/srv/logs/today -> /var/log"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/host/srv/run/lock", "/host/srv/bus", "/host/srv/l*/today/sys*"}, Bind: []config.BindMount{{Target: "/host", Source: "/"}},
				},
				see: map[string]string{
					"/host/run/lock": covered, "/host/run/user/1000/bus": covered, "/host/var/log/syslog": covered, "/host/run/user/1000": "/run/user/1000",
					"/host/var/log": "/var/log", "/run": "tmpfs", "/run/lock": missing,
				},
				mounts: []string{"/etc"},
			},
			"link to different files": { // The user could mean either of them.
				files: []string{"/srv/private -> /opt/key", "/opt/key", "/root/key"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/private"},
					Bind: []config.BindMount{{Target: "/data", Source: "/srv"}, {Target: "/opt", Source: "/root"}, {Target: "/x", Source: "/opt"}},
				},
				see: map[string]string{"/opt/key": covered, "/x/key": covered, "/x/app/run": "/opt/app/run", "/opt/.profile": "/root/.profile"},
			},
			"link in a mount to a directory that is replaced": { // The file with this path in the sandbox is another one.
				files: []string{"/srv/key -> keys/first", "/srv/keys/first", "/opt/keys/first"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/key"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}, {Target: "/srv", Source: "/opt"}},
				},
				see: map[string]string{"/data/keys/first": covered, "/srv/keys/first": "/opt/keys/first"},
			},
			"link that is only there because its directory is excluded": {
				files: []string{"/data/keys/link -> ../reason", "/srv/keys/x"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/data/keys/link"}, Blacklist: []string{"/data/keys/link", "/srv/keys"},
					Bind: []config.BindMount{{Target: "/data", Source: "/srv"}},
				},
				see: map[string]string{"/data/keys/x": missing, "/data/keys/link": arrow + "../reason", "/data/reason": covered, "/data/why?": "/srv/why?"},
			},
			"link that looks like a pattern": { // As it is the only match, the rule is not one for a pattern.
				files: []string{"/srv/now? -> /srv/reason"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/srv/r*"}, Blacklist: []string{"/data/now?"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}},
				},
				see: map[string]string{"/srv/reason": missing, "/data/reason": covered},
			},
			"default file system": { // The rule applies to it like a rule for its own path.
				files: []string{"/srv/temporary -> /tmp"},
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/data/temporary"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}}},
				see:   map[string]string{"/tmp": missing, "/data/temporary": arrow + "/tmp", "/var/tmp": "tmpfs"},
			},
			"to nothing": {
				files: []string{"/srv/x -> /data/x", "/srv/y -> missing", "/srv/z -> /proc/kcore"},
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/data/x", "/data/y", "/data/z"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv"}}},
				see:   map[string]string{"/data/x": arrow + "/data/x", "/data/y": arrow + "missing", "/data/z": arrow + "/proc/kcore", "/data/reason": "/srv/reason"},
			},
		},
		"home directory": { // Programs can store files in it, but they do not see those of the host.
			"something in it": {
				paths: &config.Paths{Mode: config.PathModeBase, Whitelist: []string{"/home/john/project/config/app"}},
				see: map[string]string{
					"/home": directory, "/home/john": "tmpfs", "/home/john/project": directory, "/home/john/project/code": missing,
					"/home/john/project/config/app": "/home/john/project/config/app",
				},
			},
			"mount in it": {
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/home/john/new/app", Source: "/opt/app"}}},
				see:   map[string]string{"/home/john": "tmpfs", "/home/john/new": directory, "/home/john/new/app/run": "/opt/app/run", "/home/john/project": missing},
			},
			"excluded": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/john"}, Whitelist: []string{"/home", "/home/john/project"}},
				see:   map[string]string{"/home": "/home", "/home/john": "tmpfs", "/home/john/.ssh": missing, "/home/john/project/code": "/home/john/project/code"},
			},
			"excluded in it": { // This alone is no reason for a home directory.
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/john/.ssh"}},
				see:   map[string]string{"/home": missing},
			},
			"available": {
				paths: &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/home", "/home/john/project"}},
				see:   map[string]string{"/home/john/.ssh/id": "/home/john/.ssh/id"},
			},
			"another one": {
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/home", Source: "/opt"}, {Target: "/home/app/x", Source: "/srv"}}},
				see:   map[string]string{"/home/john": missing, "/home/app/run": "/opt/app/run", "/home/app/x/reason": "/srv/reason"},
			},
		},
		"changeable directories": {
			"directory on the way": {
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project"}, Blacklist: []string{"/home/john/project/config/secret", "/home/john/project/.secret"},
				},
				see:      map[string]string{"/home/john/project/config/app": "/home/john/project/config/app", "/home/john/project/config/secret": covered},
				mounts:   []string{"/home/john/project/config"},
				excluded: []string{"/home/john/project/config/secret", "/home/john/project/.secret"},
			},
			"nothing on the way": {
				changeable: []string{"/home/john"},
				paths:      &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project"}, Blacklist: []string{"/home/john/project/config"}},
				see:        map[string]string{"/home/john/project/config": covered},
				excluded:   []string{"/home/john/project/config"},
			},
			"only above": { // Programs do not see the directory that they could change.
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project/config/app", "/usr/share"}, Blacklist: []string{"/usr/share/doc/README", "/home/john/.ssh"},
				},
				see: map[string]string{"/home/john/.ssh": missing, "/usr/share/doc/README": covered},
			},
			"second path": {
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project/config"}, Blacklist: []string{"/home/john/project/config/secret"},
					Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}},
				},
				see:      map[string]string{"/data/project/config/secret": covered, "/home/john/project/config/secret": covered},
				mounts:   []string{"/home/john/project", "/home/john/project/config"},
				excluded: []string{"/home/john/project/config/secret", "/home/john/project/config/secret"},
			},
			"place of a mount": {
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john"}, Bind: []config.BindMount{{Target: "/home/john/project/new/directory/app", Source: "/opt/app"}},
				},
				see:    map[string]string{"/home/john/project/new/directory/app/run": "/opt/app/run", "/home/john/project/code": "/home/john/project/code"},
				mounts: []string{"/home/john/project"}, // The other ones do not exist yet.
			},
			"configuration of pallium": {
				changeable: []string{"/home/john", "/etc"},
				additional: []netns.Mount{{Source: "/etc/pallium/virtuser", Target: "/home/jane", Original: true}},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/home/jane/jane/app", Source: "/opt/app"}}, Blacklist: []string{"/etc/ssl/key"},
				},
				see:    map[string]string{"/home/jane/jane/app/run": "/opt/app/run", "/etc/ssl/key": covered},
				mounts: []string{"/etc/pallium/virtuser/jane"}, // The rest of /etc belongs to the session.
			},
			"links that programs do not see": {
				changeable: []string{"/home/john", "/tmp", "/etc"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project/ssh", "/tmp/share/project/config", "/etc/mtab"}, Blacklist: []string{"/home/john/project/data/app"},
					Bind: []config.BindMount{{Target: "/data", Source: "/home/john/apps/app"}},
				},
				excluded: []string{"/home/john/project/config/app"},
				see: map[string]string{
					"/home/john/project/ssh/id": "/home/john/.ssh/id", "/tmp/share/project/config/app": covered, "/home/john/project/code": missing, "/data/run": "/opt/app/run",
				},
			},
			"file with a mount in its place": {
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/home/john/project/.sec*"},
					Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}, {Target: "/home/john/project/.secret", Source: "/srv/reason"}},
				},
				see:      map[string]string{"/data/project/.secret": covered, "/home/john/project/.secret": "/srv/reason"},
				mounts:   []string{"/home/john/project"},
				excluded: []string{"/home/john/project/.secret"},
			},
			"mount in the place of an excluded file": { // Programs could rename the file below it, too.
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project"}, Blacklist: []string{"/home/john/project/.sec*"},
					Bind: []config.BindMount{{Target: "/home/john/project/.secret", Source: "/srv/reason"}},
				},
				see:      map[string]string{"/home/john/project/.secret": "/srv/reason"},
				excluded: []string{"/home/john/project/.secret"},
			},
			"mount in the place of a directory with an excluded file": {
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project"}, Blacklist: []string{"/home/john/project/config/secret"},
					Bind: []config.BindMount{{Target: "/home/john/project/config", Source: "/opt/app"}},
				},
				see:      map[string]string{"/home/john/project/config/secret": missing, "/home/john/project/config/run": "/opt/app/run"},
				excluded: []string{"/home/john/project/config"},
			},
			"mount in the place of an unchangeable directory": {
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project"}, Blacklist: []string{"/home/john/project/config/secret"},
					Bind: []config.BindMount{{Target: "/home/john/project/config", Source: "/opt/app"}},
				},
				see: map[string]string{"/home/john/project/config/secret": missing},
			},
			"permitted file in the place of an excluded one": {
				files:      []string{"/home/john/other/app"},
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project/config/app"}, Blacklist: []string{"/home/john/other/app"},
					Bind: []config.BindMount{{Target: "/home/john/project/config", Source: "/home/john/other"}},
				},
				see:      map[string]string{"/home/john/project/config/app": "/home/john/project/config/app"},
				excluded: []string{"/home/john/other/app"},
			},
			"links in an excluded directory": { // Programs cannot change them.
				changeable: []string{"/home/john"},
				paths: &config.Paths{
					Mode: config.PathModeAppend, Blacklist: []string{"/data/project", "/data/project/data/app"}, Bind: []config.BindMount{{Target: "/data", Source: "/home/john"}},
					FSMount: []config.FSMount{{Target: "/home/john/project", Type: "tmpfs"}},
				},
				see:      map[string]string{"/data/project": covered, "/home/john/project": "tmpfs"},
				excluded: []string{"/home/john/project"},
			},
			"link that leads nowhere in the sandbox": { // The file is excluded, so there is no reason for a warning.
				files:      []string{"/var/keys -> /home/john/.ssh"},
				changeable: []string{"/home/john"},
				paths:      &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/host/var/keys/id"}, Bind: []config.BindMount{{Target: "/host", Source: "/"}}},
				see:        map[string]string{"/host/home/john/.ssh": "/home/john/.ssh", "/host/home/john/.ssh/id": covered},
				mounts:     []string{"/etc", "/home/john/.ssh"},
				excluded:   []string{"/home/john/.ssh/id"},
			},
			"links that match a pattern": { // They can only exclude more files.
				changeable: []string{"/home/john"},
				paths:      &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project"}, Blacklist: []string{"/home/john/project/s*h", "/home/john/project/d*a"}},
				see:        map[string]string{"/home/john/project/ssh": arrow + "../.ssh", "/home/john/.ssh": missing, "/home/john/project/config": covered},
				excluded:   []string{"/home/john/project/config"},
			},
		},
		"proc": {
			"files": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/proc/kcore", "/proc/sys", "/proc*"}, Whitelist: []string{"/proc", "/proc/sys/x"}},
				see:   map[string]string{"/proc/kcore": covered, "/proc/sys": covered},
			},
			"links of a process": { // They lead somewhere else for every program.
				files: []string{"/proc/1/cwd -> /home/john/project/config"},
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/proc/*/cwd"}, Whitelist: []string{"/home/john/project"}},
				see:   map[string]string{"/home/john/project/config": "/home/john/project/config", "/proc/1/cwd": arrow + "/home/john/project/config"},
			},
			"pattern": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/proc/*", "/dev/fd"}},
				see: map[string]string{
					"/proc/kcore": covered, "/proc/sys": covered, "/proc/1/environ": "/proc/1/environ", "/proc/self": arrow + "1",
					"/proc/mounts": arrow + "self/mounts", "/dev/fd": arrow + "/proc/self/fd",
				},
			},
		},
	} {
		t.Run(group, func(t *testing.T) {
			for name, test := range tests {
				t.Run(name, func(t *testing.T) {
					h := typicalHost(t)
					writeFiles(t, h, test.files...)
					h.open(t, test.changeable...)
					result, err := build(h, test.paths, test.additional)
					if err != nil {
						t.Fatal(err)
					}
					mounts := result.mounts
					if group == "proc" { // Every new root directory contains it, so it is not among the mounts.
						mounts = append(mounts[:1:1], append([]netns.Mount{{Source: "/proc", Target: "/proc"}}, mounts[1:]...)...)
					}
					checkMounts(t, h, mounts)
					var sources []string
					for i, m := range mounts {
						if isBind(m) && group != "proc" && lookAt(h, mounts[:i], m.Target) == m.Source {
							sources = append(sources, m.Source)
						}
					}
					if !slices.Equal(sources, test.mounts) || !slices.Equal(result.excluded, test.excluded) || len(result.warnings) > 0 {
						t.Errorf("got the additional mounts %q, the excluded files %q and the warnings %q", sources, result.excluded, result.warnings)
					}
					for path, want := range test.see {
						if got := look(h, mounts, path); got != want {
							t.Errorf("%s: programs see %q, want %q", path, got, want)
						}
					}
					for _, m := range mounts {
						if isHome := m.Target == "/home/john" && m.Type == "tmpfs" && group == "home directory"; isHome && !reflect.DeepEqual(m.Options, h.home.Options) {
							t.Errorf("got the options %v of the home directory", m.Options)
						}
						if t.Failed() {
							t.Log(m)
						}
					}
				})
			}
		})
	}

	t.Run("options", func(t *testing.T) {
		const never = unix.MS_NOSUID | unix.MS_NODEV
		terminals := map[string]string{"newinstance": "", "ptmxmode": "0666", "mode": "0620"}
		want := map[string]netns.Mount{
			"/": {Source: "pallium", Type: "tmpfs", Flags: never, Options: map[string]string{"mode": "0755"}}, "/tmp": {Type: "tmpfs", Flags: never},
			"/var/tmp": {Type: "tmpfs", Flags: never}, "/run": {Type: "tmpfs", Flags: never}, "/dev/shm": {Type: "tmpfs", Flags: never},
			"/sys": {Type: "sysfs", Flags: never | unix.MS_NOEXEC | unix.MS_RDONLY}, "/dev/mqueue": {Type: "mqueue", Flags: never | unix.MS_NOEXEC},
			"/dev/pts": {Type: "devpts", Flags: unix.MS_NOSUID | unix.MS_NOEXEC, Options: terminals},
		}
		result, err := build(typicalHost(t), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range result.mounts {
			if expected := want[m.Target]; m.Type != "" {
				delete(want, m.Target)
				expected.ReadOnly = m.Target == "/" // Programs of root find their settings and libraries there.
				if expected.Target, expected.Exact = m.Target, true; !reflect.DeepEqual(m, expected) {
					t.Errorf("got %+v, want %+v", m, expected)
				}
			}
		}
		if len(want) > 0 {
			t.Errorf("missing: %v", want)
		}
	})

	t.Run("closed directory in a changeable one", func(t *testing.T) {
		// The programs cannot rename the file itself, but one of the directories above it.
		h := typicalHost(t)
		h.open(t, "/home/john/project")
		const directory, file = "/home/john/project/config", "/home/john/project/config/secret/key"
		if err := errors.Join(os.Chmod(h.root+directory, 0o755), os.Chmod(h.root+path.Dir(file), 0o755)); err != nil {
			t.Fatal(err)
		}
		exclude := func(name string) (layout, error) {
			return build(h, &config.Paths{Mode: config.PathModeBase, Whitelist: []string{"/home/john/project"}, Blacklist: []string{name}}, nil)
		}
		result, err := exclude(file)
		if err != nil {
			t.Fatal(err)
		}
		var targets []string
		for _, m := range result.mounts {
			targets = append(targets, m.Target)
		}
		if !slices.Contains(targets, directory) || !slices.Equal(result.excluded, []string{file}) {
			t.Errorf("got mounts at %q and the excluded files %q, want also a mount at %s", targets, result.excluded, directory)
		}
		// Then, they could create a new directory with another link, or without the file.
		writeFiles(t, h, directory+"/link -> ../code")
		want := directory + "/link is a symbolic link, and the programs in the sandbox could change where it leads. Use the path /home/john/project/code instead"
		if result, err := exclude(directory + "/link"); err == nil || err.Error() != want {
			t.Errorf("got (%v, %v), want the error %q", result, err, want)
		}
		want = "The sandbox does not exclude " + directory + "/secret/missing, because there is no such file."
		if result, err := exclude(directory + "/secret/missing"); err != nil || len(result.warnings) != 1 || !strings.HasPrefix(result.warnings[0], want) {
			t.Errorf("got the warnings %q (error: %v), want %q", result.warnings, err, want)
		}
	})

	t.Run("links in proc", func(t *testing.T) {
		// They lead to files of the current process, so programs could not have created them.
		result, err := build(host{}, &config.Paths{Mode: config.PathModeBase, Bind: []config.BindMount{{Target: "/x", Source: "/proc/self/exe"}, {Target: "/y", Source: "/usr"}}}, nil)
		if err != nil || len(result.mounts) != 3 || result.mounts[1].Source != "/proc/self/exe" || result.mounts[1].Exact || !result.mounts[2].Exact {
			t.Errorf("got (%+v, %v)", result.mounts, err)
		}
	})

	t.Run("relative source", func(t *testing.T) {
		t.Chdir("/usr/lib")
		result, err := build(host{}, &config.Paths{Mode: config.PathModeBase, Bind: []config.BindMount{{Target: "/x", Source: "../share"}}}, nil)
		if err != nil || len(result.mounts) != 2 || result.mounts[1].Source != "/usr/share" {
			t.Errorf("got (%v, %v), want the source /usr/share", result.mounts, err)
		}
	})

	t.Run("errors", func(t *testing.T) {
		for name, test := range map[string]struct {
			paths config.Paths
			want  string
		}{
			"contradiction":      {config.Paths{Whitelist: []string{"/opt"}, Blacklist: []string{"/opt/"}}, "the rules for /opt contradict each other: it is both excluded and permitted"},
			"contradictory link": {config.Paths{Whitelist: []string{"/usr/bin"}, Blacklist: []string{"/bin"}}, "the rules for /usr/bin contradict each other"},
			"contradictory patterns": {
				config.Paths{Whitelist: []string{"/dev/vid*", "/dev/video0"}, Blacklist: []string{"/dev/v*"}}, "the rules for /dev/video1 contradict each other: it is both excluded and permitted",
			},
			"mount and rule": {
				config.Paths{Whitelist: []string{"/opt"}, Bind: []config.BindMount{{Target: "/opt", Source: "/root"}}},
				"the rules for /opt contradict each other: it is both permitted and replaced",
			},
			"mount at excluded path": {
				config.Paths{Blacklist: []string{"/opt"}, FSMount: []config.FSMount{{Target: "/opt", Type: "tmpfs"}}},
				"the rules for /opt contradict each other: it is both excluded and replaced",
			},
			"mount at new path": {
				config.Paths{Blacklist: []string{"/new"}, Bind: []config.BindMount{{Target: "/new", Source: "/opt"}}}, "the rules for /new contradict each other: it is both replaced and excluded",
			},
			"file system at new path": {
				config.Paths{Blacklist: []string{"/new/"}, FSMount: []config.FSMount{{Target: "/new", Type: "tmpfs"}}}, "the rules for /new contradict each other: it is both replaced and excluded",
			},
			"mount in another one": {
				config.Paths{Blacklist: []string{"/new/x/y"}, Bind: []config.BindMount{{Target: "/new", Source: "/opt"}, {Target: "/new/x/y", Source: "/root"}}},
				"the rules for /new/x/y contradict each other: it is both replaced and excluded",
			},
			"file in a mount": {
				config.Paths{Blacklist: []string{"/new/app"}, Whitelist: []string{"/opt/app"}, Bind: []config.BindMount{{Target: "/new", Source: "/opt"}}},
				"the rules for /opt/app contradict each other: it is both permitted and excluded",
			},
			"exclude proc":     {config.Paths{Blacklist: []string{"/proc"}}, "/proc and the directories of the processes in it cannot be excluded or replaced"},
			"exclude process":  {config.Paths{Blacklist: []string{"/proc/1/environ"}}, "/proc and the directories of the processes in it"},
			"exclude own file": {config.Paths{Blacklist: []string{"/proc/self/"}}, "/proc and the directories of the processes in it"},
			"mount at proc":    {config.Paths{FSMount: []config.FSMount{{Target: "/proc", Type: "tmpfs"}}}, "/proc and the directories of the processes in it"},
			"mount at process": {config.Paths{Bind: []config.BindMount{{Target: "/proc/self/x", Source: "/opt"}}}, "/proc and the directories of the processes in it"},
			"invalid pattern":  {config.Paths{Whitelist: []string{"/opt/[z-a]"}}, "the pattern /opt/[z-a] is invalid"},
			"everything":       {config.Paths{Whitelist: []string{"/"}}, "/ stands for the root directory, which cannot be available as a whole. Use the pattern /* instead"},
			"missing source": {
				config.Paths{Bind: []config.BindMount{{Target: "/x", Source: "/opt/missing"}}}, "cannot mount /opt/missing at /x: open /opt/missing: no such file or directory",
			},
			"endless link": {config.Paths{Whitelist: []string{"/loop"}, FSMount: []config.FSMount{{Target: "/loop/x", Type: "tmpfs"}}}, "cannot mount tmpfs file system at /loop/x: too many levels"},
		} {
			t.Run(name, func(t *testing.T) {
				h := typicalHost(t)
				if err := os.Symlink("loop", h.root+"/loop"); err != nil {
					t.Fatal(err)
				}
				for _, mode := range []config.PathMode{config.PathModeAppend, config.PathModeBase} {
					test.paths.Mode = mode
					if _, err := build(h, &test.paths, nil); err == nil || !strings.Contains(err.Error(), test.want) {
						t.Errorf("mode %s: got the error %v, want %q", mode, err, test.want)
					}
				}
			})
		}
	})
}

// TestChangedLinks changes the files as a program in the sandbox could do, and applies the same rules again.
func TestChangedLinks(t *testing.T) {
	const secret = "/home/john/.ssh"
	home := []netns.Mount{{Source: "/etc/pallium/virtuser/jane", Target: "/home/jane", Original: true}} // the home directory of a virtual user
	project := []config.BindMount{{Target: "/data", Source: "/home/john/project"}}
	for name, test := range map[string]struct {
		paths      config.Paths
		additional []netns.Mount
		link       string // The program replaces this file by a link.
		text       string // Without it, the link leads to the secret directory.
		path       string // to which the user should change the profile
	}{
		"permitted directory": {
			paths: config.Paths{Whitelist: []string{"/home/john/project", "/home/john/project/config"}}, link: "/home/john/project/config", path: secret,
		},
		"directory above": {
			paths: config.Paths{Whitelist: []string{"/home/john/project", "/home/john/project/config/app"}}, link: "/home/john/project/config", path: secret + "/app",
		},
		"pattern": {
			paths: config.Paths{Whitelist: []string{"/home/john/project", "/home/john/project/conf*"}}, link: "/home/john/project/config", path: secret,
		},
		"below excluded directory": {
			paths: config.Paths{Whitelist: []string{"/home/john/project", "/home/john/project/config/secret"}, Blacklist: []string{"/home/john/project/conf*"}},
			link:  "/home/john/project/config", path: secret + "/secret",
		},
		"source of a mount": {
			paths: config.Paths{Whitelist: []string{"/home/john/project"}, Bind: []config.BindMount{{Target: "/data", Source: "/home/john/project/config"}}},
			link:  "/home/john/project/config", path: secret,
		},
		"in the source of a mount": {
			paths: config.Paths{Whitelist: []string{"/home/john/project/config/app"}, Bind: project}, link: "/home/john/project/config", path: secret + "/app",
		},
		"place of a mount": {
			paths: config.Paths{Whitelist: []string{"/home/john/project"}, Bind: []config.BindMount{{Target: "/home/john/project/config", Source: "/opt/app"}}},
			link:  "/home/john/project/config", path: secret,
		},
		"place of a file system": {
			paths: config.Paths{Whitelist: []string{"/home/john/project"}, FSMount: []config.FSMount{{Target: "/home/john/project/config/new", Type: "tmpfs"}}},
			link:  "/home/john/project/config", path: secret + "/new",
		},
		"excluded directory": { // Another rule permits it, so the program could remove the link and get access to it.
			paths: config.Paths{Whitelist: []string{"/home/john"}, Blacklist: []string{"/home/john/project/config"}}, link: "/home/john/project/config", path: secret,
		},
		"excluded directory, link to an unavailable file": { // The directory has got another name, under which it is available.
			paths: config.Paths{Whitelist: []string{"/home/john/project"}, Blacklist: []string{"/home/john/project/config"}}, link: "/home/john/project/config", path: secret,
		},
		"excluded directory in a mount": {
			paths: config.Paths{Blacklist: []string{"/data/config"}, Bind: project}, link: "/home/john/project/config", text: "/data/.secret", path: "/home/john/project/.secret",
		},
		"excluded directory in a mount, link to the host": {
			paths: config.Paths{Blacklist: []string{"/home/john/project/config"}, Bind: project}, link: "/home/john/project/config", path: secret,
		},
		"excluded directory in a mount, link to a file system": {
			paths: config.Paths{Blacklist: []string{"/data/config"}, Bind: project, FSMount: []config.FSMount{{Target: "/new/tmp", Type: "tmpfs"}}},
			link:  "/home/john/project/config", text: "/new", path: "/new",
		},
		"excluded directory of a virtual user": {
			paths: config.Paths{Blacklist: []string{"/home/jane/mail/private"}}, additional: home,
			link: "/etc/pallium/virtuser/jane/mail", text: "/home/jane/.hidden", path: "/etc/pallium/virtuser/jane/.hidden/private",
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := typicalHost(t)
			writeFiles(t, h, secret+"/app", secret+"/secret/file", "/etc/pallium/virtuser/jane/mail/private/x", "/etc/pallium/virtuser/jane/.hidden/private/x")
			h.open(t, "/home/john", "/etc/pallium/virtuser/jane")
			test.paths.Mode = config.PathModeBase
			if _, err := build(h, &test.paths, test.additional); err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(os.Rename(h.root+test.link, h.root+test.link+".old"), os.Symlink(cmp.Or(test.text, "../.ssh"), h.root+test.link)); err != nil {
				t.Fatal(err)
			}
			want := test.link + " is a symbolic link, and the programs in the sandbox could change where it leads. Use the path " + test.path + " instead"
			if result, err := build(h, &test.paths, test.additional); err == nil || err.Error() != want {
				t.Errorf("got (%v, %v), want the error %q", result.mounts, err, want)
			}
			h.programs = nil // The programs of the real root could change everything anyway.
			if _, err := build(h, &test.paths, test.additional); err != nil {
				t.Errorf("got the error %v for root", err)
			}
		})
	}
}

// TestDefaultLinks checks that links do not cause errors for rules that the user cannot change.
func TestDefaultLinks(t *testing.T) {
	h := newHost(t, "/usr/lib/libc.so", "/usr/lib64 -> lib", "/lib -> usr/lib")
	h.programs = &netns.User{UID: os.Getuid() + 1}
	h.open(t, "/")
	if _, err := build(h, nil, nil); err != nil {
		t.Error(err)
	}
}

func TestWarnings(t *testing.T) {
	missing := func(name string) string {
		return "The sandbox does not exclude " + name + ", because there is no such file. If it has got another name, programs can access it."
	}
	h := typicalHost(t)
	h.open(t, "/home/john", "/opt", "/etc") // The programs only see the files in /etc that belong to the session.
	h.programs = &netns.User{UID: os.Getuid() + 1}
	paths := &config.Paths{
		Mode: config.PathModeAppend, Whitelist: []string{"/home/john/project", "/missing"},
		Blacklist: []string{
			"/home/john/project/new", "/home/john/project/new/directory/", "/home/john/project/code/", "/home/john/project/n*", "/home/john/new", "/opt/new", "/usr/new", "/etc/new",
		},
	}
	want := []string{missing("/home/john/project/new"), missing("/home/john/project/new/directory/"), missing("/home/john/project/code/")}
	if result, err := build(h, paths, nil); err != nil || !slices.Equal(result.warnings, want) {
		t.Errorf("got the warnings %q (error: %v), want %q", result.warnings, err, want)
	}
	// The same applies to paths that only exist in the sandbox.
	paths = &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/home/jane/new", "/home/jane/n*", "/home/jane/.ssh", "/data/new", "/other/new"}}
	paths.Bind = []config.BindMount{{Target: "/data", Source: "/opt/app"}, {Target: "/other", Source: "/srv"}}
	want = []string{missing("/home/jane/new"), missing("/data/new")}
	if result, err := build(h, paths, []netns.Mount{{Source: "/home/john", Target: "/home/jane"}}); err != nil || !slices.Equal(result.warnings, want) {
		t.Errorf("got the warnings %q (error: %v), want %q", result.warnings, err, want)
	}

	// A program could have left a link that leads nowhere, but not those in /srv.
	writeFiles(t, h, "/srv/link -> /nowhere", "/srv/project -> ../home/john/project", "/opt/link -> /nowhere", "/opt/loop -> loop", "/opt/usr -> ../usr",
		"/etc/pallium/virtuser/jane/link -> /nowhere")
	paths = &config.Paths{
		Mode: config.PathModeAppend, Whitelist: []string{"/opt", "/srv", "/home/john/project"},
		Blacklist: []string{
			"/srv/link", "/srv/project/new", "/opt/link", "/opt/loop", "/opt/usr/new", "/opt/l*", "/home/jane/link", "/home/jane/new", "/data/link", "/etc/pallium/virtuser/jane/link",
		},
		Bind: []config.BindMount{{Target: "/data", Source: "/etc"}, {Target: "/home/jane/new/app", Source: "/opt/app"}}, // The second one needs a new directory.
	}
	want = []string{
		missing("/srv/project/new"), missing("/opt/link"), missing("/opt/loop"), missing("/opt/usr/new"), missing("/etc/pallium/virtuser/jane/link"),
		missing("/home/jane/link"), missing("/home/jane/new"),
	}
	if result, err := build(h, paths, []netns.Mount{{Source: "/etc/pallium/virtuser/jane", Target: "/home/jane", Original: true}}); err != nil || !slices.Equal(result.warnings, want) {
		t.Errorf("got the warnings %q (error: %v), want %q", result.warnings, err, want)
	}
}

// TestHiddenDirectories checks that the user gets to know if programs can replace the files of pallium.
func TestHiddenDirectories(t *testing.T) {
	const consequence = "In the next session, pallium would use their configuration, or start their programs outside of the sandbox."
	for name, test := range map[string]struct {
		files, whitelist []string
		want             string
	}{
		"directory": {files: []string{"/home/john/.config/pallium/"}, whitelist: []string{"/home/john"}},
		"missing": {
			files: []string{"/home/john/.config/"}, whitelist: []string{"/home/john"},
			want: "Programs could create the directory /home/john/.config/pallium, because it does not exist. " + consequence,
		},
		"missing and unavailable": {files: []string{"/home/john/.config/", "/home/john/project/"}, whitelist: []string{"/home/john/project"}},
		"link": {
			files: []string{"/home/john/.config -> .settings", "/home/john/.settings/pallium -> ../files", "/home/john/files/"}, whitelist: []string{"/home/john/.settings"},
			want: "Programs could replace the symbolic link /home/john/.settings/pallium. " + consequence + " Use a directory instead of the link.",
		},
		"link to a missing directory": {
			files: []string{"/home/john/.config/pallium -> /missing"}, whitelist: []string{"/home/john"},
			want: "Programs could replace the symbolic link /home/john/.config/pallium. " + consequence + " Use a directory instead of the link.",
		},
		"unavailable link": {files: []string{"/home/john/.config/pallium -> ../files", "/home/john/files/"}, whitelist: []string{"/home/john/files"}},
	} {
		h := newHost(t, test.files...)
		h.open(t, "/home/john")
		h.hidden, h.programs = []string{"/home/john/.config/pallium"}, &netns.User{UID: os.Getuid() + 1}
		result, err := build(h, &config.Paths{Mode: config.PathModeBase, Whitelist: test.whitelist}, nil)
		if got := strings.Join(result.warnings, "\n"); err != nil || got != test.want {
			t.Errorf("%s: got the warning %q (error: %v), want %q", name, got, err, test.want)
		}
	}
}

// TestInaccessibleFiles checks what happens if it is unknown whether a rule applies to a file.
func TestInaccessibleFiles(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root has access to all files")
	}
	h := typicalHost(t)
	for name, mode := range map[string]fs.FileMode{"/home/john/project/config": 0o600, "/opt/app": 0o100} {
		if err := os.Chmod(h.root+name, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(h.root+name, 0o700) })
	}
	writeFiles(t, h, "/srv/config -> /home/john/project/config")
	current, other := &netns.User{UID: os.Getuid(), GID: os.Getgid()}, &netns.User{UID: os.Getuid() + 1}
	const unknown = "it is unknown for which files the rule %s applies: %s: permission denied"
	for name, test := range map[string]struct {
		paths    config.Paths
		programs *netns.User
		err      string // the operation for which the permission is missing
		warning  string
	}{
		"excluded":                     {config.Paths{Whitelist: []string{"/home/john"}, Blacklist: []string{"/home/john/project/config/app"}}, current, "lstat /home/john/project/config/app", ""},
		"excluded for another user":    {config.Paths{Whitelist: []string{"/home/john"}, Blacklist: []string{"/home/john/project/config/app"}}, other, "lstat /home/john/project/config/app", ""},
		"excluded deeper":              {config.Paths{Whitelist: []string{"/home/john"}, Blacklist: []string{"/home/john/project/config/secret/key"}}, current, "lstat /home/john/project/config/secret", ""},
		"excluded pattern":             {config.Paths{Whitelist: []string{"/opt"}, Blacklist: []string{"/opt/*/r*"}}, current, "open /opt/app/", ""},
		"excluded by root":             {config.Paths{Whitelist: []string{"/home/john"}, Blacklist: []string{"/home/john/project/config/app"}}, nil, "", ""},
		"not available":                {config.Paths{Whitelist: []string{"/home/john/project/code"}, Blacklist: []string{"/home/john/project/config/app"}}, current, "", ""},
		"permitted":                    {config.Paths{Whitelist: []string{"/home/john/project/config/app"}}, current, "", ""},
		"permitted for another user":   {config.Paths{Whitelist: []string{"/home/john/project/config/app"}}, other, "", "lstat /home/john/project/config/app"},
		"directory of another user":    {config.Paths{Whitelist: []string{"/root"}, Blacklist: []string{"/root/x", "/root/*"}}, current, "", ""},
		"available through a mount":    {config.Paths{Blacklist: []string{"/opt/app/r*"}, Bind: []config.BindMount{{Target: "/data", Source: "/opt"}}}, current, "open /opt/app/", ""},
		"through a link on the host":   {config.Paths{Blacklist: []string{"/host/srv/config/a*"}, Bind: []config.BindMount{{Target: "/host", Source: "/"}}}, current, "lstat /home/john/project/config/app", ""},
		"excluded in excluded":         {config.Paths{Whitelist: []string{"/opt"}, Blacklist: []string{"/opt/app", "/opt/app/r*"}}, current, "", ""},
		"directory in another in /etc": {config.Paths{Whitelist: []string{"/opt/app/run"}, Blacklist: []string{"/opt/app/r*"}}, current, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := h
			h.programs = test.programs
			if name == "directory of another user" {
				h.root = "" // Only the system has one.
			}
			test.paths.Mode = config.PathModeBase
			result, err := build(h, &test.paths, nil)
			got := ""
			if err != nil {
				got = strings.ReplaceAll(err.Error(), h.root+"/", "/")
			}
			want, rules := "", append(slices.Clone(test.paths.Blacklist), test.paths.Whitelist...)
			if test.err != "" {
				want = fmt.Sprintf(unknown, rules[0], test.err)
			}
			if got != want {
				t.Errorf("got the error %q, want %q", got, want)
			}
			warning := strings.ReplaceAll(strings.Join(result.warnings, "\n"), h.root+"/", "/")
			if want = ""; test.warning != "" {
				want = fmt.Sprintf(unknown, rules[0], test.warning)
			}
			if warning != want {
				t.Errorf("got the warning %q, want %q", warning, want)
			}
		})
	}
	t.Run("excluded link", func(t *testing.T) { // A program could have created it, and the file could be the only one that is not available.
		writeFiles(t, h, "/srv/private/link -> /home/john/project/config/app")
		h.programs = current
		paths := &config.Paths{Mode: config.PathModeBase, Blacklist: []string{"/srv/private/link"}, Bind: []config.BindMount{{Target: "/data", Source: "/srv/private"}}}
		const want = "/srv/private/link is a symbolic link, and the programs in the sandbox could change where it leads. Use the path /home/john/project/config/app instead"
		if result, err := build(h, paths, nil); err == nil || err.Error() != want {
			t.Errorf("got (%v, %v), want the error %q", result, err, want)
		}
	})
}

// TestState checks that the directory with the state of the sessions counts as excluded if programs could rename it.
func TestState(t *testing.T) {
	const directory = "/run/user/1000"
	for name, test := range map[string]struct {
		paths    config.Paths
		excluded []string
	}{
		"default":           {},
		"directory":         {config.Paths{Whitelist: []string{directory}}, []string{directory + "/pallium"}},
		"directory above":   {config.Paths{Whitelist: []string{"/run"}}, []string{directory + "/pallium"}},
		"second path":       {config.Paths{Bind: []config.BindMount{{Target: "/data", Source: directory}}}, []string{directory + "/pallium"}},
		"other file":        {config.Paths{Whitelist: []string{directory + "/bus"}}, nil},
		"excluded as well":  {config.Paths{Whitelist: []string{directory}, Blacklist: []string{directory + "/pallium"}}, []string{directory + "/pallium", directory + "/pallium"}},
		"another directory": {config.Paths{Whitelist: []string{"/run/user"}, Bind: []config.BindMount{{Target: directory, Source: "/srv"}}}, nil},
	} {
		h := newHost(t, directory+"/pallium/", directory+"/bus", "/var/run -> /run", "/srv/file")
		h.open(t, directory)
		h.state, h.programs = "/var"+directory+"/pallium", &netns.User{UID: os.Getuid() + 1}
		test.paths.Mode = config.PathModeAppend
		result, err := build(h, &test.paths, nil)
		if err != nil || !slices.Equal(result.excluded, test.excluded) {
			t.Errorf("%s: got the excluded files %q (error: %v), want %q", name, result.excluded, err, test.excluded)
		}
	}
}

// outcome is what random rules lead to.
type outcome int

const (
	usable         outcome = iota
	contradiction          // between two rules
	changeableLink         // that programs could change, so that it is not permitted
	linkInTheWay           // which is an error of the init process
	outcomes
)

// TestRandomRules compares the results of many random rules with what they should mean. It knows nothing about the way from one
// to the other. With the environment variable PALLIUM_TEST_ROUNDS, their number can be increased.
func TestRandomRules(t *testing.T) {
	const parts = 8
	rounds := 400
	if value, err := strconv.Atoi(os.Getenv("PALLIUM_TEST_ROUNDS")); err == nil {
		rounds = value
	}
	var count [outcomes]atomic.Int64
	t.Run("parts", func(t *testing.T) {
		for part := range parts {
			t.Run(strconv.Itoa(part), func(t *testing.T) {
				t.Parallel()
				for seed := part; seed < rounds; seed += parts {
					count[checkRandomRules(t, uint64(seed))].Add(1)
				}
			})
		}
	})
	t.Logf("of %d sets of rules, %d were usable, %d contradictory, %d with a link that programs could change, %d with a link in the way", rounds,
		count[usable].Load(), count[contradiction].Load(), count[changeableLink].Load(), count[linkInTheWay].Load())
	if !t.Failed() && (count[usable].Load() < int64(rounds/2) || count[changeableLink].Load() < int64(rounds/200)) {
		t.Error("too many or too few of the rules are usable")
	}
}

// checkRandomRules creates random files and rules from a number.
func checkRandomRules(t *testing.T, seed uint64) outcome {
	names := []string{"a", "b", "c"}
	var universe []string // all paths with up to three names
	for _, first := range names {
		universe = append(universe, "/"+first)
		for _, second := range names {
			universe = append(universe, "/"+first+"/"+second)
			for _, third := range names {
				universe = append(universe, "/"+first+"/"+second+"/"+third)
			}
		}
	}
	slices.Sort(universe)
	random := rand.New(rand.NewPCG(seed, 0))
	pick := func(list []string) string { return list[random.IntN(len(list))] }
	directory, err := os.MkdirTemp("", "pallium-rules-") // There are too many of them for the function TempDir of the test.
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	h := host{root: directory}
	if seed%2 == 0 {
		h.programs = &netns.User{UID: os.Getuid()} // All directories are changeable.
	}
	real := func(name string) string { // the path without links, or nothing if there is no such file
		result, err := filepath.EvalSymlinks(h.root + name)
		if err != nil {
			return ""
		}
		return cmp.Or(strings.TrimPrefix(result, h.root), "/")
	}
	contains := func(name string) bool { // whether the file exists and its directory is the one with this path
		_, err := os.Lstat(h.root + name)
		return err == nil && real(path.Dir(name)) == path.Dir(name)
	}
	for _, name := range universe {
		if info, err := os.Stat(h.root + path.Dir(name)); err != nil || !info.IsDir() || real(path.Dir(name)) != path.Dir(name) {
			continue
		}
		var err error
		switch random.IntN(8) {
		case 0: // It does not exist, and neither does anything below it.
		case 1:
			err = os.WriteFile(h.root+name, nil, 0o644)
		case 2, 3:
			var text string // Some of the links only lead to something in the sandbox.
			if text, err = filepath.Rel(path.Dir(name), pick(append([]string{"/x/a", "/x/b", "/x/c", "/y/z/a", "/y/z/b"}, universe...))); err == nil {
				err = os.Symlink(text, h.root+name)
			}
		default:
			err = os.Mkdir(h.root+name, 0o755)
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	// The rules
	paths := &config.Paths{Mode: config.PathModeBase}
	const newFileSystem = "a new file system"
	sources, permitted := make(map[string]string), make(map[string]bool)
	excluded := make(map[string]bool) // files of the host that programs must not see anywhere
	covered := make(map[string]bool)  // paths of such files at which programs must not see anything else either
	links := make(map[string]string)  // those that programs see because the path of a rule contains them
	for range random.IntN(6) {
		name := pick(universe)
		paths.Whitelist = append(paths.Whitelist, name)
		permitted[real(name)] = true
		if _, err := os.Lstat(h.root + name); err == nil {
			for _, link := range (&lookup{host: h}).trace(name).links {
				links[link.path] = link.text
			}
		}
	}
	delete(permitted, "")
	for range random.IntN(6) {
		names := splitPath(pick(append([]string{"/x/a", "/x/b/c", "/x/c", "/y/z", "/y/z/a", "/y/z/b/a"}, universe...)))
		for i := range names {
			if random.IntN(5) == 0 {
				names[i] = pick([]string{"*", "?", "[ab]"})
			}
		}
		paths.Blacklist = append(paths.Blacklist, "/"+path.Join(names...))
	}
	for range random.IntN(4) {
		source, target := pick(universe), pick(append([]string{"/x", "/y/z"}, universe...))
		if real(source) == "" || real(source) == target || real(path.Dir(target)) != path.Dir(target) && target != "/y/z" || real(target) != target && contains(target) {
			continue // Links on the way to the target have other tests.
		}
		paths.Bind = append(paths.Bind, config.BindMount{Target: target, Source: source})
		sources[target] = real(source)
	}
	contradicts := false
	exclude := func(file string, isPattern, isPath bool) {
		switch {
		case file == "", permitted[file] && isPattern, isPath && sources[file] != "" && isPattern && !contains(file):
			return // The rule for the path itself takes precedence.
		case permitted[file], isPath && sources[file] != "" && !isPattern:
			contradicts = true
		}
		excluded[file] = true
		covered[file] = covered[file] || isPath && sources[file] == ""
	}
	// onHost excludes everything to which a pattern leads on the host.
	onHost := func(pattern string, isPattern, isPath bool) {
		matches, err := filepath.Glob(h.root + pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range matches {
			exclude(real(strings.TrimPrefix(name, h.root)), isPattern, isPath)
		}
	}
	for _, pattern := range paths.Blacklist {
		onHost(pattern, isPattern(pattern), true)
	}
	// They are defaults, so a rule for the same path takes precedence.
	var defaults []netns.Mount
	for range random.IntN(3) {
		if target := pick(append([]string{"/x", "/y"}, universe...)); real(target) == target || !contains(target) && real(path.Dir(target)) == path.Dir(target) {
			defaults = append(defaults, netns.Mount{Target: target, Type: "tmpfs"})
			isExcluded := slices.ContainsFunc(paths.Blacklist, func(name string) bool { return !isPattern(name) && real(name) == target })
			if sources[target] == "" && !permitted[target] && !isExcluded {
				sources[target] = newFileSystem
				delete(covered, target)
			}
		}
	}
	// nearest returns the last path on the way from a directory, which does not count, to a file for which the function is true.
	nearest := func(directory, name string, f func(string) bool) string {
		for ; name != "/" && name != directory; name = path.Dir(name) {
			if f(name) {
				return name
			}
		}
		return ""
	}
	// original returns the path on the host of what programs would see at a path without links if nothing was excluded.
	original := func(name string) string {
		switch own := nearest("", name, func(name string) bool { return permitted[name] || sources[name] != "" }); {
		case sources[own] == newFileSystem, own == "":
			return ""
		case sources[own] != "":
			return path.Join(sources[own], strings.TrimPrefix(name, own))
		}
		return name
	}
	// Programs can find other files at the excluded paths.
	replaced := make(map[string]bool) // paths of default mounts that the profile excludes
	var search func(where string, names []string, isPattern bool, count int)
	search = func(where string, names []string, isPattern bool, count int) {
		if len(names) == 0 {
			file := original(where)
			switch {
			case sources[where] == newFileSystem && !isPattern:
				replaced[where] = true
			case sources[where] != "":
				contradicts = contradicts || !isPattern
			case file != "" && contains(file):
				exclude(file, isPattern, file == where)
			}
			return
		}
		name, rest := names[0], names[1:]
		if strings.ContainsAny(name, "*?[") {
			for _, candidate := range []string{"a", "b", "c", "x", "y", "z"} {
				if fits, _ := path.Match(name, candidate); fits {
					search(where, append([]string{candidate}, rest...), true, count)
				}
			}
			return
		}
		next := path.Join(where, name)
		text, isLink := links[next]
		if file := original(next); file != "" {
			if info, err := os.Lstat(h.root + file); err == nil { // Otherwise, the link is there if the directory is excluded.
				if isLink = info.Mode()&fs.ModeSymlink != 0; isLink {
					text, _ = os.Readlink(h.root + file)
				}
				if isLink && file != next { // The user could also mean the place to which it leads on the host.
					onHost(path.Join(append([]string{file}, rest...)...), isPattern, false)
				}
			}
		}
		switch {
		case !isLink:
			search(next, rest, isPattern, count)
		case count < maxLinks: // Otherwise, the links lead nowhere.
			search(where, append(splitPath(text), rest...), isPattern, count+1)
		}
	}
	for _, pattern := range paths.Blacklist {
		search("/", splitPath(pattern), isPattern(pattern), 0)
	}
	for name := range replaced {
		delete(sources, name)
		covered[name] = true
	}
	for name := range permitted {
		contradicts = contradicts || sources[name] != "" && sources[name] != newFileSystem
	}

	result, err := build(h, paths, defaults)
	description := fmt.Sprintf("seed %d, whitelist %q, blacklist %q, mounts %v, defaults %v", seed, paths.Whitelist, paths.Blacklist, paths.Bind, defaults)
	switch {
	case err != nil && strings.Contains(err.Error(), "contradict"):
		if !contradicts {
			t.Fatalf("%s: got the error %v", description, err)
		}
		return contradiction
	case err != nil && strings.Contains(err.Error(), "is a symbolic link") && h.programs != nil:
		return changeableLink
	case err != nil || contradicts:
		t.Fatalf("%s: got the error %v", description, err)
	}
	failed := func() bool {
		if t.Failed() {
			t.Log(description)
			for _, m := range result.mounts {
				t.Log(m)
			}
		}
		return t.Failed()
	}
	isUnnecessary := func(m netns.Mount) bool { return m.Deny && replaced[m.Target] && !contains(m.Target) }
	if !slices.ContainsFunc(result.mounts, isUnnecessary) { // Nothing is there without the default mount, but this does no harm.
		if checkMounts(t, h, result.mounts, paths.Bind...); failed() {
			t.FailNow()
		}
	}
	impossible := false
	for i, m := range result.mounts { // The init process reports an error in this case, because the link can be from a program.
		impossible = impossible || m.Exact && linkBefore(h, result.mounts[:i], m.Target) != ""
	}
	if impossible {
		return linkInTheWay
	}

	if h.programs != nil { // Then, they must not be able to rename a directory in which something is excluded or replaced.
		for _, m := range result.mounts {
			if m.Link || isBind(m) && m.Source == m.Target {
				continue
			}
			for name := path.Dir(m.Target); name != "/"; name = path.Dir(name) {
				file := lookAt(h, result.mounts, name)
				isInHostDirectory := strings.HasPrefix(file, "/") && lookAt(h, result.mounts, path.Dir(name)) == path.Dir(file)
				if isInHostDirectory && !slices.ContainsFunc(result.mounts, func(other netns.Mount) bool { return other.Target == name }) {
					t.Errorf("%v: programs can rename %s", m, name)
				}
			}
		}
	}

	// In a mount namespace of its own, a program can also rename what a mount covers. This matters if there is something excluded in it.
	var protected []string
	for i, m := range result.mounts {
		file := lookAt(h, result.mounts[:i], m.Target)
		isInHostDirectory := strings.HasPrefix(lookAt(h, result.mounts[:i], path.Dir(m.Target)), "/")
		if h.programs == nil || !strings.HasPrefix(file, "/") || !isInHostDirectory || isBind(m) && m.Source == file {
			continue
		}
		for name := range excluded {
			if isInside(name, file) && !slices.Contains(protected, file) {
				protected = append(protected, file)
			}
		}
	}
	got := slices.DeleteFunc(slices.Clone(result.excluded), func(name string) bool { return !contains(name) }) // See isUnnecessary.
	slices.Sort(got)
	slices.Sort(protected)
	if got = slices.Compact(got); !slices.Equal(got, protected) {
		t.Errorf("got the excluded files %q, want %q", got, protected)
	}

	for _, name := range paths.Blacklist {
		if isPattern(name) || slices.Contains(paths.Whitelist, name) {
			continue // A path in both lists is only possible if a mount makes it lead to something else in the sandbox.
		}
		if got := open(h, result.mounts, name); strings.HasPrefix(got, "/") {
			t.Errorf("programs see %s at the excluded path %s", got, name)
		}
	}
	if failed() {
		t.FailNow()
	}

	// expected returns the file of the host that programs should see at a path, or nothing.
	expected := func(name string) string {
		own := nearest("", name, func(name string) bool {
			return permitted[name] || covered[name] || sources[name] != "" || excluded[name] && original(name) == name
		})
		if file := original(own); excluded[file] && file != own { // Then, the rules for the file in the mount decide.
			own = nearest("", name, func(name string) bool { return sources[name] != "" })
		}
		switch {
		case own == "" || sources[own] == newFileSystem:
			return ""
		case sources[own] == "" && permitted[own]:
			return name
		case sources[own] == "":
			return ""
		}
		file := path.Join(sources[own], strings.TrimPrefix(name, own))
		if rule := nearest(sources[own], file, func(name string) bool { return permitted[name] || excluded[name] }); excluded[rule] {
			return ""
		}
		return file
	}
	for _, name := range append(slices.Clone(universe), "/x", "/x/a", "/x/b/a", "/x/c", "/y", "/y/z", "/y/z/a", "/y/z/c/b") {
		if linkBefore(h, result.mounts, name) != "" {
			continue // This is another name for a path that has its own turn.
		}
		want := expected(name)
		if want != "" && !contains(want) {
			want = ""
		}
		got := lookAt(h, result.mounts, name)
		if text, isLink := strings.CutPrefix(got, arrow); isLink {
			if link, err := os.Readlink(h.root + cmp.Or(want, name)); err != nil || link != text {
				t.Errorf("%s: programs see a link to %q at %s, want %q", description, text, name, want)
			}
			continue
		}
		if want != "" {
			if info, err := os.Lstat(h.root + want); err != nil || info.Mode()&fs.ModeSymlink != 0 {
				want = "the link " + want
			}
		}
		if !strings.HasPrefix(got, "/") {
			got = ""
		}
		if got != want {
			t.Errorf("%s: programs see %q at %s, want %q", description, got, name, want)
		}
	}
	if failed() {
		t.FailNow()
	}
	return usable
}
