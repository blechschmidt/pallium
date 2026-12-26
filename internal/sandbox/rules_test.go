package sandbox

import (
	"os"
	"path"
	"reflect"
	"strings"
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
)

// look returns what programs see at a path after the given mounts. It follows the symbolic links on the way, but not the last
// one.
func look(t *testing.T, h host, mounts []netns.Mount, name string) string {
	t.Helper()
	names := splitPath(name)
	where := "/"
	for links := 0; len(names) > 1; {
		next := path.Join(where, names[0])
		names = names[1:]
		text, isLink := strings.CutPrefix(lookAt(h, mounts, next), arrow)
		if !isLink {
			where = next
			continue
		}
		if links++; links > maxLinks {
			t.Fatalf("%s: too many links", name)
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
		case m.Type == "" && !m.Link && !m.Deny: // This is a bind mount.
			result = missing
			if text, exists := h.readLink(m.Source + rest); text != "" {
				result = arrow + text
			} else if exists {
				result = m.Source + rest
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

// checkMounts makes sure that every mount is possible and necessary.
func checkMounts(t *testing.T, h host, mounts []netns.Mount) {
	t.Helper()
	for i, m := range mounts {
		before := lookAt(h, mounts[:i], m.Target)
		switch {
		case m.Link && before != missing && before != directory:
			t.Errorf("%v: this would fail, because programs already see %q there", m, before)
		case m.Type == "" && !m.Link && !m.Deny && before == m.Source:
			t.Errorf("%v: this has no effect", m)
		case m.Deny && before == missing:
			t.Errorf("%v: there is nothing to hide", m)
		}
	}
}

// typicalHost returns a host with the files that matter for the default rules.
func typicalHost(t *testing.T) host {
	t.Helper()
	h := newHost(t,
		"/usr/bin/ls", "/usr/lib/libc.so", "/usr/lib64/ld.so", "/usr/share/doc/README", "/usr/local/bin/tool", "/usr/local/doc -> ../share/doc", "/usr/sbin/ip",
		"/bin -> usr/bin", "/sbin -> usr/sbin", "/lib -> usr/lib", "/lib64 -> usr/lib64",
		"/etc/ssl/key", "/etc/hosts", "/etc/passwd", "/etc/resolv.conf -> ../run/resolv.conf", "/etc/mtab -> /proc/self/mounts",
		"/etc/pallium/profiles/x.json", "/etc/pallium/virtuser/jane/",
		"/home/john/.ssh/id", "/home/john/project/code", "/home/john/project/.secret", "/root/.profile", "/opt/app/run", "/.hidden",
		"/var/log/syslog", "/var/tmp/file", "/var/run -> ../run", "/var/lock -> ../run/lock", "/run/user/1000/bus", "/run/lock/", "/tmp/file",
		"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/sda", "/dev/video0", "/dev/video1",
		"/srv/why?", "/srv/reason", "/dev/ptmx", "/dev/fd -> /proc/self/fd", "/dev/pts/0", "/dev/shm/file", "/sys/kernel/x", "/proc/kcore", "/proc/sys/x", "/proc/1/environ", "/proc/self -> 1", "/proc/mounts -> self/mounts",
	)
	h.replaced, h.hidden = []string{"/etc/resolv.conf", "/etc/passwd"}, "/etc/pallium"
	return h
}

func TestPathRules(t *testing.T) {
	for group, tests := range map[string]map[string]struct {
		paths      *config.Paths
		additional []netns.Mount
		see        map[string]string // what programs see at a path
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
					"/usr": "/usr", "/home": directory, "/home/john": directory, "/home/john/.ssh": missing,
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
			"another directory": { // It can contain something with the same name, to which the rule does not apply.
				paths: &config.Paths{Mode: config.PathModeAppend, Bind: []config.BindMount{{Target: "/etc", Source: "/etc"}}},
				see:   map[string]string{"/etc/pallium/profiles/x.json": "/etc/pallium/profiles/x.json"},
			},
		},
		"proc": {
			"files": {
				paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/proc/kcore", "/proc/sys", "/proc*"}, Whitelist: []string{"/proc", "/proc/sys/x"}},
				see:   map[string]string{"/proc/kcore": covered, "/proc/sys": covered},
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
					mounts, err := build(h, test.paths, test.additional)
					if err != nil {
						t.Fatal(err)
					}
					if group == "proc" { // Every new root directory contains it, so it is not among the mounts.
						mounts = append(mounts[:1:1], append([]netns.Mount{{Source: "/proc", Target: "/proc"}}, mounts[1:]...)...)
					}
					checkMounts(t, h, mounts)
					for path, want := range test.see {
						if got := look(t, h, mounts, path); got != want {
							t.Errorf("%s: programs see %q, want %q", path, got, want)
						}
					}
					if t.Failed() {
						for _, m := range mounts {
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
		mounts, err := build(typicalHost(t), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range mounts {
			if expected := want[m.Target]; m.Type != "" {
				delete(want, m.Target)
				if expected.Target = m.Target; !reflect.DeepEqual(m, expected) {
					t.Errorf("got %+v, want %+v", m, expected)
				}
			}
		}
		if len(want) > 0 {
			t.Errorf("missing: %v", want)
		}
	})

	t.Run("relative source", func(t *testing.T) {
		h := typicalHost(t)
		t.Chdir(h.root + "/opt")
		current, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		mounts, err := build(h, &config.Paths{Mode: config.PathModeBase, Bind: []config.BindMount{{Target: "/x", Source: "../root"}}}, nil)
		if want := path.Dir(current) + "/root"; err != nil || len(mounts) != 2 || mounts[1].Source != want {
			t.Errorf("got (%v, %v), want the source %s", mounts, err, want)
		}
	})

	t.Run("errors", func(t *testing.T) {
		for name, test := range map[string]struct {
			paths config.Paths
			want  string
		}{
			"contradiction":      {config.Paths{Whitelist: []string{"/opt"}, Blacklist: []string{"/opt/"}}, "the rules for /opt contradict each other: it is both excluded and permitted"},
			"contradictory link": {config.Paths{Whitelist: []string{"/usr/bin"}, Blacklist: []string{"/bin"}}, "the rules for /usr/bin contradict each other"},
			"mount and rule": {
				config.Paths{Whitelist: []string{"/opt"}, Bind: []config.BindMount{{Target: "/opt", Source: "/root"}}},
				"the rules for /opt contradict each other: it is both permitted and replaced",
			},
			"mount at excluded path": {
				config.Paths{Blacklist: []string{"/opt"}, FSMount: []config.FSMount{{Target: "/opt", Type: "tmpfs"}}},
				"the rules for /opt contradict each other: it is both excluded and replaced",
			},
			"exclude proc":     {config.Paths{Blacklist: []string{"/proc"}}, "/proc and the directories of the processes in it cannot be excluded or replaced"},
			"exclude process":  {config.Paths{Blacklist: []string{"/proc/1/environ"}}, "/proc and the directories of the processes in it"},
			"exclude own file": {config.Paths{Blacklist: []string{"/proc/self/"}}, "/proc and the directories of the processes in it"},
			"mount at proc":    {config.Paths{FSMount: []config.FSMount{{Target: "/proc", Type: "tmpfs"}}}, "/proc and the directories of the processes in it"},
			"mount at process": {config.Paths{Bind: []config.BindMount{{Target: "/proc/self/x", Source: "/opt"}}}, "/proc and the directories of the processes in it"},
			"invalid pattern":  {config.Paths{Whitelist: []string{"/opt/[z-a]"}}, "the pattern /opt/[z-a] is invalid"},
			"endless link":     {config.Paths{Whitelist: []string{"/loop"}, FSMount: []config.FSMount{{Target: "/loop/x", Type: "tmpfs"}}}, "cannot mount tmpfs file system at /loop/x: too many levels"},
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
