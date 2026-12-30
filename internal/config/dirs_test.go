package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// noDatabase is a password database without entries.
func noDatabase(int) (string, error) { return "", errors.New("no such user") }

func TestProfileLocation(t *testing.T) {
	t.Run("user", func(t *testing.T) {
		for name, test := range map[string]struct {
			system  system
			want    string
			wantErr string
		}{
			"HOME": {
				system: system{uid: 1000, home: "/home/jane", homeOf: noDatabase},
				want:   "/home/jane/.config/pallium/profiles/tor.json",
			},
			"no HOME": {
				system: system{uid: 1000, homeOf: func(uid int) (string, error) { return fmt.Sprintf("/users/%d", uid), nil }},
				want:   "/users/1000/.config/pallium/profiles/tor.json",
			},
			"relative HOME": {
				system: system{uid: 1000, home: "jane", homeOf: func(int) (string, error) { return "/home/jane", nil }},
				want:   "/home/jane/.config/pallium/profiles/tor.json",
			},
			"no information": {
				system: system{uid: 1000, homeOf: noDatabase},
				wantErr: "cannot determine the home directory, because the variable HOME does not contain an absolute path: " +
					"no such user",
			},
		} {
			t.Run(name, func(t *testing.T) {
				dirs, err := findDirs(test.system)
				if test.wantErr != "" {
					if err == nil || err.Error() != test.wantErr {
						t.Errorf("got the error %q, want %q", err, test.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				checkProfileLocation(t, dirs, "tor", test.want)
			})
		}
	})
	t.Run("root", func(t *testing.T) {
		// The home directory has no effect, because sudo can leave the variable HOME unchanged.
		dirs, err := findDirs(system{uid: 0, home: "/home/jane", homeOf: noDatabase})
		if err != nil {
			t.Fatal(err)
		}
		checkProfileLocation(t, dirs, "tor", "/etc/pallium/profiles/tor.json")
		if got, want := dirs.VirtualUsers(), "/etc/pallium/virtuser"; got != want {
			t.Errorf("got the directory %q for virtual users, want %q", got, want)
		}
		if got, want := dirs.Config(), "/etc/pallium"; got != want {
			t.Errorf("got the directory %q for the configuration, want %q", got, want)
		}
	})
	t.Run("file", func(t *testing.T) {
		t.Chdir(t.TempDir())
		directory, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		dirs := Dirs{config: "/home/jane/.config/pallium"}
		for nameOrPath, want := range map[string]string{
			"/tmp/tor.json":              "/tmp/tor.json",
			"/tmp//a/../tor":             "/tmp/tor",
			"./tor.json":                 directory + "/tor.json",
			"a/tor.yml":                  directory + "/a/tor.yml",
			"../tor.json":                filepath.Dir(directory) + "/tor.json",
			"/run/pallium/profile_a/b":   "/run/pallium/profile_a/b",
			"tor.json":                   "/home/jane/.config/pallium/profiles/tor.json.json",
			"..":                         "/home/jane/.config/pallium/profiles/...json",
			"a name with spaces and \"'": "/home/jane/.config/pallium/profiles/a name with spaces and \"'.json",
		} {
			checkProfileLocation(t, dirs, nameOrPath, want)
			if !strings.Contains(nameOrPath, "/") {
				continue
			}
			if files, err := dirs.ProfileFiles(nameOrPath); err != nil || !slices.Equal(files, []string{want}) {
				t.Errorf("got the files %q (%v) for %q, want %q", files, err, nameOrPath, want)
			}
		}
		if location, err := dirs.ProfileLocation(""); err == nil {
			t.Errorf("got the location %q for an empty name, want an error", location)
		}
		if files, err := dirs.ProfileFiles(""); err == nil {
			t.Errorf("got the files %q for an empty name, want an error", files)
		}
	})
}

func checkProfileLocation(t *testing.T, dirs Dirs, nameOrPath, wantPath string) {
	t.Helper()
	if got, err := dirs.ProfileLocation(nameOrPath); err != nil || got != "file://"+wantPath {
		t.Errorf("got (%q, %v) for %q, want file://%s", got, err, nameOrPath, wantPath)
	}
}

// addProfiles creates empty files in a new profile directory. A name that ends with a slash is that of a directory, and one that
// ends with @ is a link without a target.
func addProfiles(t *testing.T, names ...string) Dirs {
	t.Helper()
	dirs := Dirs{config: t.TempDir()}
	if err := os.Mkdir(dirs.Profiles(), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		path := filepath.Join(dirs.Profiles(), strings.TrimRight(name, "/@"))
		var err error
		switch name[len(name)-1] {
		case '/':
			err = os.Mkdir(path, 0o700)
		case '@':
			err = os.Symlink("/does/not/exist", path)
		default:
			err = os.WriteFile(path, nil, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return dirs
}

// TestProfileFiles checks which of several files with the same name counts.
func TestProfileFiles(t *testing.T) {
	for name, test := range map[string]struct {
		existing, want []string
	}{
		"all":        {[]string{"tor.json", "tor.yaml", "tor.yml"}, []string{"tor.yml", "tor.yaml", "tor.json"}},
		".yml":       {[]string{"tor.json", "tor.yml"}, []string{"tor.yml", "tor.json"}},
		".yaml":      {[]string{"tor.json", "tor.yaml"}, []string{"tor.yaml", "tor.json"}},
		"only YAML":  {[]string{"tor.yaml"}, []string{"tor.yaml"}},
		"only JSON":  {[]string{"tor.json", "tor.txt", "tor", "tor.YML", ".tor.yml", "a-tor.yml", "tor.yml.bak"}, []string{"tor.json"}},
		"directory":  {[]string{"tor.json", "tor.yml/", "tor.yaml/"}, []string{"tor.json"}},
		"link":       {[]string{"tor.json", "tor.yml@"}, []string{"tor.yml", "tor.json"}},
		"none":       {[]string{"other.yml", "tor", "tor.json/"}, nil},
		"other name": {[]string{"tor.yml.yml", "tor.yml.json"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			dirs := addProfiles(t, test.existing...)
			want := make([]string, len(test.want))
			for i, name := range test.want {
				want[i] = filepath.Join(dirs.Profiles(), name)
			}
			got, err := dirs.ProfileFiles("tor")
			if len(want) > 0 {
				if err != nil || !slices.Equal(got, want) {
					t.Errorf("got (%q, %v), want %q", got, err, want)
				}
				return
			}
			message := "cannot find the profile: there is no file tor.yml, tor.yaml or tor.json in " + dirs.Profiles()
			if !errors.Is(err, fs.ErrNotExist) || err.Error() != message {
				t.Errorf("got (%q, %v), want the error %q", got, err, message)
			}
		})
	}
	t.Run("no directory", func(t *testing.T) {
		dirs := Dirs{config: "/does/not/exist"}
		if got, err := dirs.ProfileFiles("tor"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("got (%q, %v), want an error", got, err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		// It could be that a file takes precedence although pallium does not see it.
		name := strings.Repeat("a", 300)
		dirs := addProfiles(t)
		want := "cannot find the profile: lstat " + dirs.Profiles() + "/" + name + ".yml: file name too long"
		if got, err := dirs.ProfileFiles(name); err == nil || err.Error() != want {
			t.Errorf("got (%q, %v), want the error %q", got, err, want)
		}
	})
}

// TestSharedLocation checks that a session belongs to the name of the profile, and that former versions of pallium use the same
// location.
func TestSharedLocation(t *testing.T) {
	dirs := Dirs{config: "/etc/pallium"}
	for location, want := range map[string]string{
		"file:///etc/pallium/profiles/tor.json":     "file:///etc/pallium/profiles/tor.json",
		"file:///etc/pallium/profiles/tor.yml":      "file:///etc/pallium/profiles/tor.json",
		"file:///etc/pallium/profiles/a b.c.yaml":   "file:///etc/pallium/profiles/a b.c.json",
		"file:///etc/pallium/profiles/tor.yml.json": "file:///etc/pallium/profiles/tor.yml.json",
		"file:///etc/pallium/profiles/tor.txt":      "file:///etc/pallium/profiles/tor.txt",
		"file:///etc/pallium/profiles/.yml":         "file:///etc/pallium/profiles/.yml",
		"file:///etc/pallium/profiles/a/tor.yml":    "file:///etc/pallium/profiles/a/tor.yml",
		"file:///home/jane/tor.yml":                 "file:///home/jane/tor.yml",
		"mem://1/ABC":                               "mem://1/ABC",
	} {
		if got := dirs.SharedLocation(location); got != want {
			t.Errorf("got %s for %s, want %s", got, location, want)
		}
	}
}

func TestPrivate(t *testing.T) {
	database := func(uid int) (string, error) { return fmt.Sprintf("/users/%d", uid), nil }
	for name, test := range map[string]struct {
		system system
		want   []string
	}{
		"user":           {system{uid: 1000, home: "/home/jane", homeOf: noDatabase}, []string{"/home/jane/.config/pallium", "/home/jane/.cache/pallium"}},
		"own cache":      {system{uid: 1000, home: "/home/jane", cache: "/cache", homeOf: noDatabase}, []string{"/home/jane/.config/pallium", "/cache/pallium"}},
		"no environment": {system{uid: 1000, homeOf: database}, []string{"/users/1000/.config/pallium", "/users/1000/.cache/pallium"}},
		"root":           {system{homeOf: noDatabase}, []string{"/etc/pallium", "/var/cache/pallium"}},
	} {
		dirs, err := findDirs(test.system)
		if err != nil {
			t.Fatal(err)
		}
		if got := dirs.Private(); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
	// The environment is that of the current user, and says nothing about others.
	t.Setenv("HOME", "/home/jane")
	t.Setenv("XDG_CACHE_HOME", "/cache")
	if dirs, err := DirsOf(0); err != nil || !reflect.DeepEqual(dirs.Private(), []string{"/etc/pallium", "/var/cache/pallium"}) {
		t.Errorf("got %+v (%v) for root", dirs, err)
	}
	if dirs, err := DirsOf(os.Getuid()); err == nil && strings.HasPrefix(dirs.Config(), "/home/jane/") || err == nil && strings.HasPrefix(dirs.Cache(), "/cache/") {
		t.Errorf("got %+v for the current user", dirs)
	}
}

func TestProfileName(t *testing.T) {
	dirs := Dirs{config: "/etc/pallium"}
	for path, want := range map[string]string{
		"/etc/pallium/profiles/tor.json":      "tor",
		"/etc/pallium/profiles/a b.c.json":    "a b.c",
		"/etc/pallium/profiles/tor.yml":       "tor",
		"/etc/pallium/profiles/tor.json.yaml": "tor.json",
		"/etc/pallium/profiles/tor":           "/etc/pallium/profiles/tor",
		"/etc/pallium/profiles/.json":         "/etc/pallium/profiles/.json",
		"/etc/pallium/profiles/work/tor.json": "/etc/pallium/profiles/work/tor.json",
		"/home/jane/tor.json":                 "/home/jane/tor.json",
	} {
		if got := dirs.ProfileName(path); got != want {
			t.Errorf("got %q for %s, want %q", got, path, want)
		}
	}
}

func TestProfileNames(t *testing.T) {
	dirs := Dirs{config: t.TempDir()}
	if names, err := dirs.ProfileNames(); err != nil || len(names) > 0 {
		t.Errorf("got (%q, %v) without a profile directory, want nothing", names, err)
	}
	dirs = addProfiles(t, "tor.json", "a.json", "a-b.yml", "a.b.yaml", "tor.yaml", "tor.yml", "notes.txt", ".hidden.json", ".yml", "json",
		"directory.json/", "link.yml@")
	names, err := dirs.ProfileNames()
	if want := []string{"a", "a-b", "a.b", "link", "tor"}; err != nil || !slices.Equal(names, want) {
		t.Errorf("got (%q, %v), want %q", names, err, want)
	}
	for _, name := range names {
		files, err := dirs.ProfileFiles(name)
		if err != nil || dirs.ProfileName(files[0]) != name {
			t.Errorf("the files of %q are %q (%v)", name, files, err)
		}
	}
}

// unprivileged skips a test if it runs as root, for whom pallium does not look for a directory and all files belong to
// the right user.
func unprivileged(t *testing.T) int {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("this test requires a user without root privileges")
	}
	return uid
}

func TestCreateConfig(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077)) // Some administrators use this value, and it must not matter.
	for name, test := range map[string]struct {
		uid  int
		mode os.FileMode
	}{"root": {0, 0o755}, "other user": {1000, 0o700}} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dirs := Dirs{config: filepath.Join(root, "parent", "pallium"), uid: test.uid}
			expect := func(path string, want os.FileMode) {
				t.Helper()
				if err := dirs.CreateConfig(); err != nil {
					t.Fatal(err)
				}
				if info, err := os.Stat(path); err != nil || info.Mode() != os.ModeDir|want {
					t.Errorf("%s: got %v (%v), want the permissions %v", path, info, err, want)
				}
			}
			expect(dirs.config, test.mode)
			expect(filepath.Dir(dirs.config), 0o700)
			// An existing directory stays as it is.
			if err := os.Chmod(dirs.config, 0o710); err != nil {
				t.Fatal(err)
			}
			expect(dirs.config, 0o710)

			if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			dirs.config = filepath.Join(root, "file", "pallium")
			want := "cannot create the directory for the configuration: mkdir " + root + "/file: not a directory"
			if err := dirs.CreateConfig(); err == nil || err.Error() != want {
				t.Errorf("got the error %v, want %s", err, want)
			}
		})
	}
}

func TestCacheDir(t *testing.T) {
	for name, test := range map[string]struct {
		system system
		want   string
	}{
		"root":           {system{uid: 0, home: "/home/jane", cache: "/home/jane/cache"}, "/var/cache/pallium"},
		"default":        {system{uid: 1000, home: "/home/jane"}, "/home/jane/.cache/pallium"},
		"XDG_CACHE_HOME": {system{uid: 1000, home: "/home/jane", cache: "/data"}, "/data/pallium"},
		"relative":       {system{uid: 1000, home: "/home/jane", cache: "data"}, "/home/jane/.cache/pallium"},
	} {
		t.Run(name, func(t *testing.T) {
			if dirs, err := findDirs(test.system); err != nil || dirs.Cache() != test.want {
				t.Errorf("got (%q, %v), want %q", dirs.Cache(), err, test.want)
			}
		})
	}
}

func TestCreateCache(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077))
	uid, root := os.Getuid(), t.TempDir()
	mode := os.FileMode(0o700)
	if uid == 0 {
		mode = 0o755
	}
	dirs := Dirs{cache: filepath.Join(root, "parent", "pallium"), uid: uid}
	for range 2 { // The second time, it exists.
		if err := dirs.CreateCache(); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(dirs.cache); err != nil || info.Mode() != os.ModeDir|mode {
			t.Errorf("got %v (%v), want the permissions %v", info, err, mode)
		}
	}

	expect := func(dirs Dirs, want string) {
		t.Helper()
		if err := dirs.CreateCache(); err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %s", err, want)
		}
	}
	expect(Dirs{cache: dirs.cache, uid: uid + 1},
		fmt.Sprintf("cannot use the directory for the cache: %s belongs to the user with the ID %d", dirs.cache, uid))
	if err := os.Chmod(dirs.cache, 0o770); err != nil {
		t.Fatal(err)
	}
	expect(dirs, "cannot use the directory for the cache: other users can write to "+dirs.cache)
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	expect(Dirs{cache: filepath.Join(root, "file", "pallium"), uid: uid},
		"cannot create the directory for the cache: mkdir "+root+"/file: not a directory")
}

func TestRuntimeDir(t *testing.T) {
	t.Run("root", func(t *testing.T) {
		dirs, err := findDirs(system{uid: 0, runtime: t.TempDir(), sharedMemory: "/dev/shm"})
		if err != nil || dirs.runtime != "/run/pallium" {
			t.Errorf("got (%q, %v), want /run/pallium", dirs.runtime, err)
		}
	})

	uid := unprivileged(t)
	directory := func(t *testing.T, mode os.FileMode, elements ...string) string {
		t.Helper()
		path := filepath.Join(elements...)
		if err := os.Mkdir(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil { // The umask can have removed permissions.
			t.Fatal(err)
		}
		return path
	}

	t.Run("user", func(t *testing.T) {
		root := t.TempDir()
		own := directory(t, 0o700, root, "own")
		public := directory(t, 0o777, root, "public")
		group := directory(t, 0o770, root, "group")
		link := filepath.Join(root, "link")
		if err := os.Symlink(own, link); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(root, "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		loggedIn := directory(t, 0o755, root, "user")
		fromLogin := directory(t, 0o700, loggedIn, strconv.Itoa(uid))
		notLoggedIn := directory(t, 0o755, root, "empty")
		shared := fmt.Sprintf("%s/pallium-%d", public, uid)

		for _, test := range []struct{ name, runtime, runtimeOfAll, want string }{
			{"XDG_RUNTIME_DIR", own, loggedIn, own + "/pallium"},
			{"XDG_RUNTIME_DIR with slash", own + "/", loggedIn, own + "/pallium"},
			{"no XDG_RUNTIME_DIR", "", loggedIn, fromLogin + "/pallium"},
			{"relative XDG_RUNTIME_DIR", "own", loggedIn, fromLogin + "/pallium"},
			{"missing XDG_RUNTIME_DIR", root + "/missing", loggedIn, fromLogin + "/pallium"},
			{"XDG_RUNTIME_DIR is a file", file, loggedIn, fromLogin + "/pallium"},
			{"XDG_RUNTIME_DIR is a link", link, loggedIn, fromLogin + "/pallium"},
			{"XDG_RUNTIME_DIR of root", "/", loggedIn, fromLogin + "/pallium"},
			{"writable for everybody", public, loggedIn, fromLogin + "/pallium"},
			{"writable for the group", group, loggedIn, fromLogin + "/pallium"},
			{"not logged in", "", notLoggedIn, shared},
			{"no directory at all", root + "/missing", root + "/missing", shared},
		} {
			t.Run(test.name, func(t *testing.T) {
				t.Chdir(root)
				dirs, err := findDirs(system{
					uid: uid, home: "/home/jane", runtime: test.runtime, runtimeOfAll: test.runtimeOfAll, sharedMemory: public,
				})
				if err != nil || dirs.runtime != test.want {
					t.Errorf("got (%q, %v), want %q", dirs.runtime, err, test.want)
				}
			})
		}
	})

	t.Run("creation", func(t *testing.T) {
		dirs := Dirs{runtime: filepath.Join(t.TempDir(), "pallium"), uid: uid}
		for _, step := range []string{"new", "existing", "too many permissions"} {
			if step == "too many permissions" {
				if err := os.Chmod(dirs.runtime, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := dirs.Runtime(); err != nil || got != dirs.runtime {
				t.Fatalf("%s: got (%q, %v), want %q", step, got, err, dirs.runtime)
			}
			info, err := os.Stat(dirs.runtime)
			if err != nil {
				t.Fatal(err)
			}
			if want := os.ModeDir | 0o700; info.Mode() != want {
				t.Errorf("%s: got the mode %v, want %v", step, info.Mode(), want)
			}
		}
	})

	t.Run("untrusted", func(t *testing.T) {
		root := t.TempDir()
		own := directory(t, 0o700, root, "own")
		link := filepath.Join(root, "link")
		if err := os.Symlink(own, link); err != nil {
			t.Fatal(err)
		}
		dangling := filepath.Join(root, "dangling")
		if err := os.Symlink(root+"/missing", dangling); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(root, "file")
		if err := os.WriteFile(file, nil, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			name    string
			dirs    Dirs
			wantErr string
		}{
			{"other user", Dirs{runtime: own, uid: uid + 1}, fmt.Sprintf("%s belongs to the user with the ID %d", own, uid)},
			{"link", Dirs{runtime: link, uid: uid}, link + " is not a directory"},
			{"dangling link", Dirs{runtime: dangling, uid: uid}, dangling + " is not a directory"},
			{"file", Dirs{runtime: file, uid: uid}, file + " is not a directory"},
			{"writable", Dirs{runtime: directory(t, 0o722, root, "writable"), uid: uid}, "other users can write to " + root + "/writable"},
		} {
			t.Run(test.name, func(t *testing.T) {
				path, err := test.dirs.Runtime()
				if want := "cannot use the runtime directory: " + test.wantErr; err == nil || err.Error() != want {
					t.Errorf("got (%q, %v), want the error %q", path, err, want)
				}
			})
		}
		if _, err := os.Lstat(root + "/missing"); !errors.Is(err, os.ErrNotExist) {
			t.Error("pallium has created a directory through a link")
		}
		if _, err := (Dirs{runtime: root + "/missing/pallium", uid: uid}).Runtime(); !errors.Is(err, os.ErrNotExist) ||
			!strings.HasPrefix(err.Error(), "cannot create the runtime directory: ") {
			t.Errorf("got the error %v, want one that says that the parent directory is missing", err)
		}
	})
}

// TestFindDirs tries the real system.
func TestFindDirs(t *testing.T) {
	uid := unprivileged(t)
	home, runtime := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home+"/cache")
	t.Setenv("XDG_RUNTIME_DIR", runtime)
	if err := os.Chmod(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	dirs, err := FindDirs()
	want := Dirs{config: home + "/.config/pallium", cache: home + "/cache/pallium", runtime: runtime + "/pallium", uid: uid}
	if err != nil || dirs != want {
		t.Errorf("got (%+v, %v), want %+v", dirs, err, want)
	}

	t.Setenv("HOME", "")
	dirs, err = FindDirs()
	if err == nil && !filepath.IsAbs(dirs.config) {
		t.Errorf("got the relative path %q", dirs.config)
	}
}
