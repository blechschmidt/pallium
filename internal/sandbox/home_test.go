package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// skeleton creates a directory with a file and returns its path.
func skeleton(t *testing.T) string {
	t.Helper()
	return newHost(t, "/.config/program", "/.profile").root
}

func expectMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode(); got != want {
		t.Errorf("%s has the mode %v, want %v", path, got, want)
	}
}

func TestPrepareHome(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0)) // The permissions must not depend on it.
	jane := config.VirtualUser{Name: "jane", Skeleton: skeleton(t)}
	homes := t.TempDir() + "/virtuser"
	prepare := func(t *testing.T, user config.VirtualUser) string {
		t.Helper()
		home, err := prepareHome(t.Context(), homes, user, nil)
		if want := filepath.Join(homes, user.Name, "home"); err != nil || home != want {
			t.Fatalf("got (%q, %v), want %q", home, err, want)
		}
		return home
	}
	exists := func(path string) bool {
		_, err := os.Lstat(path)
		return err == nil
	}

	t.Run("new", func(t *testing.T) {
		home := prepare(t, jane)
		if !exists(home+"/.config/program") || !exists(home+"/.profile") {
			t.Error("the content of the skeleton is missing")
		}
		for _, directory := range []string{homes, homes + "/jane", home} {
			expectMode(t, directory, fs.ModeDir|0o700)
		}
	})
	t.Run("existing", func(t *testing.T) {
		home := filepath.Join(homes, "jane", "home")
		if err := errors.Join(os.Remove(home+"/.profile"), os.Chmod(home, 0o755)); err != nil {
			t.Fatal(err)
		}
		prepare(t, config.VirtualUser{Name: "jane", Skeleton: "/missing"}) // It is not necessary any more.
		if exists(home + "/.profile") {
			t.Error("a file that the user had deleted exists again")
		}
		expectMode(t, home, fs.ModeDir|0o755) // The user can have a reason for this.
	})
	t.Run("no skeleton", func(t *testing.T) {
		home := prepare(t, config.VirtualUser{Name: "empty", NoSkeleton: true})
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Errorf("got the files %v (error: %v)", entries, err)
		}
	})
	t.Run("interrupted", func(t *testing.T) {
		directory := filepath.Join(homes, "interrupted")
		if err := os.MkdirAll(directory+"/home.new/rest", 0o700); err != nil {
			t.Fatal(err)
		}
		home := prepare(t, config.VirtualUser{Name: "interrupted", Skeleton: jane.Skeleton})
		if !exists(home+"/.profile") || exists(home+"/rest") || exists(directory+"/home.new") {
			t.Error("the home directory contains the rest of the interrupted attempt, or the skeleton is missing")
		}
	})
	t.Run("link", func(t *testing.T) { // Users can store the directory elsewhere.
		elsewhere := t.TempDir()
		if err := errors.Join(os.MkdirAll(homes+"/link", 0o700), os.Symlink(elsewhere, homes+"/link/home")); err != nil {
			t.Fatal(err)
		}
		home := prepare(t, config.VirtualUser{Name: "link", Skeleton: jane.Skeleton})
		if exists(home + "/.profile") {
			t.Error("the skeleton has been copied to an existing directory")
		}
	})
	t.Run("simultaneous", func(t *testing.T) {
		var files []string // There have to be enough of them to keep the first one busy until the others start.
		for i := range 200 {
			files = append(files, fmt.Sprintf("/directory%d/file", i))
		}
		large := config.VirtualUser{Name: "several", Skeleton: newHost(t, files...).root}
		results := make(chan error)
		const count = 8
		for range count {
			go func() {
				home, err := prepareHome(t.Context(), homes, large, nil)
				if err == nil && !exists(home+"/directory99/file") {
					err = errors.New("the home directory is incomplete")
				}
				results <- err
			}()
		}
		for range count {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		if err := os.MkdirAll(homes+"/busy", 0o700); err != nil {
			t.Fatal(err)
		}
		lock, err := sysutil.OpenLocked(t.Context(), homes+"/busy/lock")
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if home, err := prepareHome(ctx, homes, config.VirtualUser{Name: "busy", NoSkeleton: true}, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("got (%q, %v), want an error", home, err)
		}
	})

	t.Run("errors", func(t *testing.T) {
		notDirectory := filepath.Join(homes, "file")
		if err := errors.Join(os.MkdirAll(notDirectory, 0o700), os.WriteFile(notDirectory+"/home", nil, 0o600)); err != nil {
			t.Fatal(err)
		}
		for name, test := range map[string]struct {
			user  config.VirtualUser
			owner *netns.User
			want  string
		}{
			"missing skeleton": {
				config.VirtualUser{Name: "failed", Skeleton: "/missing"}, nil,
				`cannot prepare the home directory of the virtual user "failed": cannot copy the skeleton. The property "skeleton" of ` +
					`the virtual user selects another directory, and false creates an empty home directory: open /missing: no such file`,
			},
			"file":        {config.VirtualUser{Name: "file", NoSkeleton: true}, nil, notDirectory + "/home: not a directory"},
			"other owner": {jane, &netns.User{UID: os.Getuid() + 1}, "belongs to the user with the ID "},
		} {
			t.Run(name, func(t *testing.T) {
				home, err := prepareHome(t.Context(), homes, test.user, test.owner)
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Errorf("got (%q, %v), want the error %q", home, err, test.want)
				}
			})
		}
		if exists(homes+"/failed/home") || exists(homes+"/failed/home.new") {
			t.Error("there is an incomplete home directory")
		}
	})

	t.Run("owner", func(t *testing.T) {
		if os.Getuid() != 0 {
			t.Skip("only root can create files for others")
		}
		owner := &netns.User{UID: 1234, GID: 1235, Groups: []int{1236}}
		makeAccessible(t, jane.Skeleton)
		shared, secret := jane.Skeleton+"/shared", t.TempDir()+"/secret"
		if err := errors.Join(
			os.WriteFile(shared, nil, 0o640), os.Chown(shared, 0, 1236), os.WriteFile(secret, []byte("secret"), 0o600),
		); err != nil {
			t.Fatal(err)
		}
		makeAccessible(t, filepath.Dir(secret))
		user := config.VirtualUser{Name: "owner", Skeleton: jane.Skeleton}
		for range 2 {
			home, err := prepareHome(t.Context(), homes, user, owner)
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{home, home + "/.config", home + "/.config/program", home + "/shared"} {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if system := info.Sys().(*syscall.Stat_t); system.Uid != 1234 || system.Gid != 1235 {
					t.Errorf("%s belongs to %d:%d", path, system.Uid, system.Gid)
				}
			}
			expectMode(t, home, fs.ModeDir|0o700)
		}

		// The owner could have created this link, so it must not lead to the files of others.
		user.Name = "curious"
		if err := os.Symlink(secret, jane.Skeleton+"/link"); err != nil {
			t.Fatal(err)
		}
		home, err := prepareHome(t.Context(), homes, user, owner)
		want := "cannot copy the skeleton for the user with the ID 1234, who runs the programs."
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "/link: permission denied") {
			t.Errorf("got (%q, %v), want an error", home, err)
		}
		if exists(homes+"/curious/home") || exists(homes+"/curious/home.new") {
			t.Error("there is an incomplete home directory")
		}
	})
}

// makeAccessible lets everyone search the directories on the way to a temporary directory, and read this directory.
func makeAccessible(t *testing.T, directory string) {
	t.Helper()
	for ; directory != os.TempDir() && directory != "/"; directory = filepath.Dir(directory) {
		if err := os.Chmod(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNew(t *testing.T) {
	account := Account{Name: "jane", Home: "/home/jane", UID: 1000, GID: 1000, Shell: "/bin/sh"}
	find := func(mounts []netns.Mount, target string) *netns.Mount {
		for _, m := range mounts {
			if m.Target == target {
				return &m
			}
		}
		return nil
	}
	create := func(t *testing.T, c config.Sandbox, homes string) netns.Config {
		t.Helper()
		c.Hostname = "computer"
		s, err := New(t.Context(), Settings{Config: c, Account: account, Homes: homes, Programs: map[string]string{"runsc": "/bin/true"}})
		if err != nil {
			t.Fatal(err)
		}
		result := netns.Config{Files: map[string]netns.File{"/etc/resolv.conf": {}}}
		s.Configure(&result)
		return result
	}

	t.Run("unrestricted", func(t *testing.T) {
		want := netns.Config{Files: map[string]netns.File{"/etc/resolv.conf": {}}}
		if got := create(t, config.Sandbox{}, ""); !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, want %+v", got, want)
		}
	})
	for name, test := range map[string]struct {
		sandbox               config.Sandbox
		disableUserNamespaces bool
	}{
		"only user namespaces": {config.Sandbox{DisableUserNamespaces: true}, true},
		"only real user":       {config.Sandbox{User: "jane"}, false},
		"only gvisor":          {config.Sandbox{GVisor: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			got := create(t, test.sandbox, "")
			want := netns.Restrictions{NoNewPrivileges: true, DisableKeyrings: true, DisableUserNamespaces: test.disableUserNamespaces}
			if got.Mounts != nil || got.Restrictions != want {
				t.Errorf("got %+v, want no mounts and %+v", got, want)
			}
			if (got.GVisor != nil) != test.sandbox.GVisor || got.GVisor != nil && got.GVisor.Runsc != "/bin/true" {
				t.Errorf("got the installation %+v of gVisor", got.GVisor)
			}
		})
	}
	t.Run("only paths", func(t *testing.T) {
		got := create(t, config.Sandbox{Paths: &config.Paths{Mode: config.PathModeAppend}}, "")
		if find(got.Mounts, "/") == nil || find(got.Mounts, "/usr") == nil || find(got.Mounts, "/home/jane") != nil || len(got.Files) != 1 ||
			!got.Restrictions.NoNewPrivileges || !got.Restrictions.DisableKeyrings {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("persistent home", func(t *testing.T) {
		homes := t.TempDir()
		got := create(t, config.Sandbox{VirtualUser: &config.VirtualUser{Name: "jane", NoSkeleton: true}}, homes)
		want := netns.Mount{Source: homes + "/jane/home", Target: "/home/jane", Original: true, Exact: true}
		if home := find(got.Mounts, "/home/jane"); home == nil || !reflect.DeepEqual(*home, want) {
			t.Errorf("got the mount %+v, want %+v", home, want)
		}
		for _, path := range []string{"/etc/resolv.conf", "/etc/passwd", "/etc/group", "/etc/hostname"} {
			if _, ok := got.Files[path]; !ok {
				t.Errorf("%s is missing", path)
			}
		}
	})
	t.Run("base mode", func(t *testing.T) { // Even in this mode, programs can find out the name of the user.
		c := config.Sandbox{VirtualUser: &config.VirtualUser{Name: "jane", NoSkeleton: true}, Paths: &config.Paths{Mode: config.PathModeBase}}
		got := create(t, c, t.TempDir())
		var targets []string
		for _, m := range got.Mounts {
			targets = append(targets, m.Target)
		}
		slices.Sort(targets)
		if want := []string{"/", "/etc/group", "/etc/hostname", "/etc/passwd", "/home/jane"}; !slices.Equal(targets, want) {
			t.Errorf("got mounts at %q, want %q", targets, want)
		}
	})
	t.Run("temporary home", func(t *testing.T) {
		homes := t.TempDir()
		original := account
		defer func() { account = original }()
		for _, user := range []*netns.User{nil, {UID: 1234, GID: 1235, Groups: []int{1235}}} {
			account.User = user
			got := create(t, config.Sandbox{VirtualUser: &config.VirtualUser{Name: "$tmp"}}, homes)
			want := netns.Mount{
				Source: "pallium", Target: "/home/jane", Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV, Options: map[string]string{"mode": "0700"}, Exact: true,
			}
			if user != nil {
				want.Options["uid"], want.Options["gid"] = "1234", "1235"
			}
			if home := find(got.Mounts, "/home/jane"); home == nil || !reflect.DeepEqual(*home, want) {
				t.Errorf("got the mount %+v, want %+v", home, want)
			}
		}
		if entries, err := os.ReadDir(homes); err != nil || len(entries) != 0 {
			t.Errorf("there are files outside of the sandbox: %v (error: %v)", entries, err)
		}
	})
	t.Run("directory for sockets", func(t *testing.T) {
		original := account
		defer func() { account = original }()
		account.RuntimeDir = "/run/user/1234"
		for _, mode := range []config.PathMode{config.PathModeAppend, config.PathModeBase} {
			got := create(t, config.Sandbox{Paths: &config.Paths{Mode: mode}}, "")
			want := account.PrivateDirectory("/run/user/1234")
			want.Exact = true
			if directory := find(got.Mounts, "/run/user/1234"); directory == nil || !reflect.DeepEqual(*directory, want) {
				t.Errorf("mode %v: got the mount %+v, want %+v", mode, directory, want)
			}
		}
	})
	t.Run("directories of the user", func(t *testing.T) {
		// The profile makes a part of the home directory available, in which there are also files of pallium.
		h := newHost(t, "/home/project/pallium/profile", "/home/project/cache/", "/home/other")
		home := h.root + "/home"
		t.Setenv("HOME", home+"/project/..")
		s, err := New(t.Context(), Settings{
			Config: config.Sandbox{Paths: &config.Paths{Mode: config.PathModeBase, Whitelist: []string{home + "/project"}}},
			Hidden: []string{home + "/project/pallium", home + "/project/cache", home + "/missing"},
		})
		if err != nil {
			t.Fatal(err)
		}
		own := Account{}.PrivateDirectory(home)
		own.Exact = true
		want := []netns.Mount{
			emptyDirectory("/"), own, {Source: home + "/project", Target: home + "/project", Exact: true},
			{Target: home + "/project/pallium", Deny: true, Exact: true}, {Target: home + "/project/cache", Deny: true, Exact: true},
		}
		want[0].Exact = true
		if got := s.layout.mounts; !reflect.DeepEqual(got, want) {
			t.Errorf("got the mounts\n%+v\nwant\n%+v", got, want)
		}
	})
	t.Run("invalid rules", func(t *testing.T) {
		c := config.Sandbox{Paths: &config.Paths{Mode: config.PathModeAppend, Blacklist: []string{"/proc"}}}
		const want = "cannot restrict the file system: /proc and the directories of the processes in it"
		if s, err := New(t.Context(), Settings{Config: c}); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("got (%+v, %v), want the error %q", s, err, want)
		}
	})
}

// TestExcluded checks that the sandbox notices excluded files with a new name, and that it keeps programs from renaming them.
func TestExcluded(t *testing.T) {
	h := newHost(t, "/tree/visible", "/tree/secret")
	create := func(c config.Sandbox) *Sandbox {
		t.Helper()
		if c.Paths == nil {
			c.Paths = &config.Paths{Mode: config.PathModeBase, Whitelist: []string{h.root + "/tree"}, Blacklist: []string{h.root + "/tree/secret*"}}
		}
		s, err := New(t.Context(), Settings{Config: c, Programs: map[string]string{"runsc": "/bin/true"}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := create(config.Sandbox{})
	if err := os.Rename(h.root+"/tree/secret", h.root+"/tree/new"); err != nil {
		t.Fatal(err)
	}
	if got := s.Close(); len(got) != 1 || !strings.Contains(got[0], "/tree/secret, which the profile excludes, is now at ") || len(s.Warnings()) > 0 {
		t.Errorf("got the warnings %q at the start and %q at the end", s.Warnings(), got)
	}

	var files []string
	for i := range maxGuarded + 1 {
		files = append(files, fmt.Sprintf("/tree/secret-%d", i))
	}
	writeFiles(t, h, files...)
	s = create(config.Sandbox{})
	if atEnd := s.Close(); len(s.layout.excluded) != len(files) || len(s.Warnings()) > 0 || len(atEnd) > 0 {
		t.Errorf("got %d excluded files and the warnings %q at the start and %q at the end", len(s.layout.excluded), s.Warnings(), atEnd)
	}

	// Mount namespaces are only a problem if programs could rename an excluded file.
	directory := &config.Paths{Mode: config.PathModeBase, Whitelist: []string{h.root + "/tree/visible"}, Blacklist: []string{h.root + "/tree/secret-1"}}
	for name, test := range map[string]struct {
		sandbox     config.Sandbox
		isPrevented bool
		warning     string
	}{
		"default":                 {isPrevented: true},
		"unavailable directory":   {sandbox: config.Sandbox{Paths: directory}},
		"no user namespaces":      {sandbox: config.Sandbox{DisableUserNamespaces: true}},
		"gvisor":                  {sandbox: config.Sandbox{GVisor: true}},
		"permitted":               {sandbox: config.Sandbox{AllowMountNamespaces: true}, warning: "because the property \"unpriv_user_ns\" is true."},
		"permitted and no reason": {sandbox: config.Sandbox{AllowMountNamespaces: true, Paths: directory}},
	} {
		if test.isPrevented && !netns.CanDisableMountNamespaces() {
			test.isPrevented, test.warning = false, "because pallium cannot prevent this"
		}
		s := create(test.sandbox)
		s.Close()
		var c netns.Config
		s.Configure(&c)
		if c.Restrictions.DisableMountNamespaces != test.isPrevented {
			t.Errorf("%s: got the restrictions %+v", name, c.Restrictions)
		}
		if got := strings.Join(s.Warnings(), "\n"); (got == "") != (test.warning == "") || !strings.Contains(got, test.warning) {
			t.Errorf("%s: got the warning %q, want %q", name, got, test.warning)
		}
	}
}

// TestPrograms checks for whom the rules matter.
func TestPrograms(t *testing.T) {
	current, other := &netns.User{UID: os.Getuid(), GID: os.Getgid()}, &netns.User{UID: 1234, GID: 1235}
	for name, test := range map[string]struct {
		settings Settings
		want     *netns.User
	}{
		"current user":    {Settings{}, current},
		"root":            {Settings{Root: true}, nil},
		"root on gvisor":  {Settings{Root: true, Config: config.Sandbox{GVisor: true}}, current},
		"other user":      {Settings{Root: true, Account: Account{User: other}}, other},
		"explicit root":   {Settings{Root: true, Account: Account{User: &netns.User{}}}, nil},
		"other on gvisor": {Settings{Root: true, Config: config.Sandbox{GVisor: true}, Account: Account{User: other}}, other},
		"without root":    {Settings{Config: config.Sandbox{GVisor: true}}, current},
	} {
		if got := (&Sandbox{Settings: test.settings}).programs(); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, test.want)
		}
	}
}

func TestUnavailable(t *testing.T) {
	paths := &config.Paths{
		Blacklist: []string{"/dev/kvm"}, Whitelist: []string{"/dev/video*", "/opt", "/dev/null"},
		Bind:    []config.BindMount{{Target: "/dev/snd", Source: "/dev/snd"}, {Target: "/camera", Source: "/dev/video0"}},
		FSMount: []config.FSMount{{Target: "/sys/fs/bpf", Type: "bpf"}, {Target: "/scratch", Type: "tmpfs"}},
	}
	for _, test := range []struct {
		sandbox config.Sandbox
		want    []string
	}{
		{config.Sandbox{Paths: paths, GVisor: true}, []string{"/dev/video*", "/dev/snd", "/sys/fs/bpf"}},
		{config.Sandbox{Paths: paths}, nil},
		{config.Sandbox{GVisor: true}, nil},
	} {
		if got := Unavailable(test.sandbox); !slices.Equal(got, test.want) {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
	if !slices.Contains(paths.Whitelist, "/opt") {
		t.Error("the rules have changed")
	}
}
