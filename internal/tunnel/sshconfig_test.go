package tunnel

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/hops"
)

func TestSSHIncludes(t *testing.T) {
	for line, want := range map[string][]string{
		"Include config.d/*.conf":                     {"config.d/*.conf"},
		"  \tinclude\t~/.ssh/other   /etc/another \r": {"~/.ssh/other", "/etc/another"},
		"INCLUDE=a":                          {"a"},
		"Include = a b":                      {"a", "b"},
		`Include "a file" 'b file' c`:        {"a file", "b file", "c"},
		`Include "a`:                         {"a"},
		"Include a # comment":                {"a"},
		"Include a#b":                        {"a#b"},
		"# Include a":                        nil,
		"Include":                            nil,
		"Include ":                           nil,
		"IncludeOther a":                     nil,
		"Host include\n  User include\n":     nil,
		"Host *\n  Include a\nInclude b\n\n": {"a", "b"},
	} {
		if got := sshIncludes(line); !slices.Equal(got, want) {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
}

// trustedFile is a file that belongs to root on every system.
const trustedFile = "/etc/passwd"

// writeFiles creates files with the given paths, which are relative to the directory.
func writeFiles(t *testing.T, directory string, files map[string]string) {
	t.Helper()
	for path, content := range files {
		path = filepath.Join(directory, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSSHConfigSearch(t *testing.T) {
	home := t.TempDir()
	path := func(name string) string { return filepath.Join(home, name) }
	writeFiles(t, home, map[string]string{
		".ssh/config":     "Include relative config.d/* missing [\nHost other\n  Include ~/tilde " + trustedFile + "\n",
		".ssh/relative":   "Include config\n", // ssh reports the endless loop.
		".ssh/config.d/a": "Include " + path("absolute"),
		".ssh/config.d/b": "",
		".ssh/unused":     "",
		"tilde":           "",
		"absolute":        "",
		"option":          "Include option2",
		".ssh/option2":    "",
		"separate":        "",
		"system/config":   "Include included",
		"system/included": "",
		"included":        "",
	})
	defer func(paths []string) { sshSystemConfigs = paths }(sshSystemConfigs)
	sshSystemConfigs = nil
	t.Chdir(home)

	want := []string{
		path(".ssh/config"), path(".ssh/config.d/a"), path(".ssh/config.d/b"), path(".ssh/relative"), path("absolute"),
		path("tilde"), trustedFile,
	}
	for _, test := range []struct {
		args []string
		want []string // in addition to the files that ssh always reads
	}{
		{nil, nil},
		{[]string{"-v", "-F", "option", "-p", "22"}, []string{path("option"), path(".ssh/option2")}},
		{[]string{"-F" + path("separate")}, []string{path("separate")}},
		{[]string{"-F"}, nil},
		{[]string{"-F", "none"}, []string{path("none")}}, // This is not a file, but it does not matter.
	} {
		search := sshConfigSearch{home: home, visited: make(map[string]bool)}
		search.addAll(test.args)
		got := slices.Sorted(maps.Keys(search.visited))
		if want := slices.Sorted(slices.Values(append(test.want, want...))); !slices.Equal(got, want) {
			t.Errorf("%q: got the files %q, want %q", test.args, got, want)
		}
		content, err := os.ReadFile(trustedFile)
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(search.files, func(file File) bool { return string(file.Path) == trustedFile }); i < 0 {
			t.Errorf("%q: %s is missing among the files of root", test.args, trustedFile)
		} else if string(search.files[i].Content) != string(content) {
			t.Errorf("%q: got the content %q", test.args, search.files[i].Content)
		}
		if os.Getuid() != 0 && len(search.files) != 1 {
			t.Errorf("%q: got %d files of root, want one", test.args, len(search.files))
		}
	}
	t.Run("relative to the system", func(t *testing.T) {
		search := sshConfigSearch{home: home, visited: make(map[string]bool)}
		search.add(path("system/config"), path("system"), 0)
		if !search.visited[path("system/included")] || len(search.visited) != 2 {
			t.Errorf("got the files %q", slices.Sorted(maps.Keys(search.visited)))
		}
	})
	t.Run("depth", func(t *testing.T) {
		files := make(map[string]string)
		for i := range 2 * maxIncludeDepth {
			files[strconv.Itoa(i)] = "Include " + strconv.Itoa(i+1)
		}
		directory := t.TempDir()
		writeFiles(t, directory, files)
		search := sshConfigSearch{visited: make(map[string]bool)}
		search.add(filepath.Join(directory, "0"), directory, 0)
		if got := len(search.visited); got != maxIncludeDepth+1 {
			t.Errorf("got %d files, want %d", got, maxIncludeDepth+1)
		}
	})
}

func TestReadConfig(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config")
	owner := os.Getuid()
	for mode, want := range map[os.FileMode]bool{0o644: true, 0o600: true, 0o664: false, 0o646: false} {
		if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		content, trusted, err := readConfig(path)
		if want = want && owner == 0; err != nil || string(content) != "content" || trusted != want {
			t.Errorf("%v: got %q, %t, %v, want %t", mode, content, trusted, err, want)
		}
	}
	if _, trusted, err := readConfig(trustedFile); err != nil || !trusted {
		t.Errorf("%s does not seem to belong to root (%v)", trustedFile, err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("#", maxConfigSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(directory, "pipe")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{path, pipe, directory, "/dev/zero"} { // The function must not wait or use much memory.
		if content, trusted, err := readConfig(path); len(content) > 0 || trusted || err != nil {
			t.Errorf("%s: got %d bytes, %t, %v", path, len(content), trusted, err)
		}
	}
	if _, _, err := readConfig(filepath.Join(directory, "missing")); err == nil {
		t.Error("got no error for a file that does not exist")
	}
}

func TestIsControlledByRoot(t *testing.T) {
	for _, test := range []struct {
		owner uint32
		mode  os.FileMode
		want  bool
	}{{0, 0o644, true}, {0, 0o600, true}, {0, 0o664, false}, {0, 0o646, false}, {1000, 0o644, false}, {1000, 0o400, false}} {
		if got := isControlledByRoot(test.owner, test.mode); got != test.want {
			t.Errorf("got %t for the owner %d and %v", got, test.owner, test.mode)
		}
	}
}

func TestTrustedFiles(t *testing.T) {
	defer func(paths []string) { sshSystemConfigs = paths }(sshSystemConfigs)
	sshSystemConfigs = []string{trustedFile}
	contains := func(files []File) bool {
		return slices.ContainsFunc(files, func(file File) bool { return string(file.Path) == trustedFile })
	}
	if files := TrustedFiles([]hops.Hop{&hops.Dummy{}, &hops.SSH{}, &hops.SSH{Args: []string{"-F", "/etc/group"}}}); !contains(files) {
		t.Errorf("%s is missing", trustedFile)
	} else if last := files[len(files)-1]; string(last.Path) != "/etc/group" {
		t.Errorf("got %s as the last file", last.Path)
	}
	if files := TrustedFiles([]hops.Hop{&hops.Dummy{}, &hops.SOCKS{}}); len(files) > 0 {
		t.Errorf("got %d files without ssh", len(files))
	}
}
