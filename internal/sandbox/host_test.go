package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const arrow = " -> "

// newHost returns a host with the given files. The path of a directory ends with a slash, and a symbolic link consists of its
// path, an arrow, and its text.
func newHost(t *testing.T, files ...string) host {
	t.Helper()
	root := t.TempDir()
	for _, file := range files {
		name, text, isLink := strings.Cut(file, arrow)
		path := filepath.Join(root, name)
		err := os.MkdirAll(filepath.Dir(path), 0o755)
		switch {
		case isLink:
			err = errors.Join(err, os.Symlink(text, path))
		case strings.HasSuffix(name, "/"):
			err = errors.Join(err, os.MkdirAll(path, 0o755))
		default:
			err = errors.Join(err, os.WriteFile(path, nil, 0o644))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return host{root: root}
}

func TestFind(t *testing.T) {
	h := newHost(t,
		"/dev/video0", "/dev/video1", "/dev/video10", "/dev/video-link -> video0", "/dev/dangling -> missing", "/dev/.hidden", "/dev/null",
		"/a/b/c/file", "/a/b/file", "/a/file", "/a/.b/file", "/a/link -> b", "/a/[x]", "/a/back\\slash", "/a/ä", "/a/line\nbreak",
		"/data/^", "/data/!", "/data/]", "/data/-", "/data/a", "/data/b",
	)
	for name, test := range map[string]struct {
		pattern string
		want    []string
	}{
		"file":                  {"/dev/null", []string{"/dev/null"}},
		"directory":             {"/dev", []string{"/dev"}},
		"root":                  {"/", []string{""}},
		"missing":               {"/missing", nil},
		"below file":            {"/dev/null/x", nil},
		"dangling link":         {"/dev/dangling", []string{"/dev/dangling"}},
		"through link":          {"/a/link/file", []string{"/a/link/file"}},
		"several slashes":       {"//dev///null", []string{"/dev/null"}},
		"slash after directory": {"/a/b/", []string{"/a/b"}},
		"slash after link":      {"/a/link/", []string{"/a/link"}},
		"slash after file":      {"/dev/null/", nil},

		"asterisk":              {"/dev/video*", []string{"/dev/video-link", "/dev/video0", "/dev/video1", "/dev/video10"}},
		"question mark":         {"/dev/video?", []string{"/dev/video0", "/dev/video1"}},
		"set":                   {"/dev/video[0-9]", []string{"/dev/video0", "/dev/video1"}},
		"negated set":           {"/dev/video[!0]*", []string{"/dev/video-link", "/dev/video1", "/dev/video10"}},
		"everything":            {"/*", []string{"/a", "/data", "/dev"}},
		"not hidden":            {"/dev/*d*n", []string{}},
		"hidden":                {"/dev/.*", []string{"/dev/.hidden"}},
		"in directory":          {"/a/*/file", []string{"/a/b/file", "/a/link/file"}},
		"slash after pattern":   {"/a/*/", []string{"/a/b", "/a/link"}},
		"no match":              {"/x*/y", nil},
		"any depth":             {"/a/**/file", []string{"/a/b/c/file", "/a/b/file", "/a/file"}},
		"any depth at the end":  {"/a/**", []string{"/a"}},
		"any depth, then slash": {"/a/**/*/", []string{"/a/b", "/a/b/c", "/a/link"}},
		"two asterisks":         {"/dev/v**0", []string{"/dev/video0", "/dev/video10"}},

		"unfinished set":     {"/a/[x]", nil}, // A shell would also need a backslash or [[] for a bracket.
		"bracket":            {"/a/[[]x]", []string{"/a/[x]"}},
		"only bracket":       {"/a/[", nil},
		"bracket in set":     {"/data/[]a]", []string{"/data/]", "/data/a"}},
		"bracket not in set": {"/data/[!]ab]", []string{"/data/!", "/data/-", "/data/^"}},
		"circumflex":         {"/data/[^a]", []string{"/data/^", "/data/a"}},
		"hyphen":             {"/data/[a-]", []string{"/data/-", "/data/a"}},
		"backslash":          {`/a/back\*`, []string{`/a/back\slash`}},
		"backslash in set":   {`/a/back[\]slash`, []string{`/a/back\slash`}},
		"character":          {"/a/?", []string{"/a/b", "/a/ä"}},
		"line break":         {"/a/line*break", []string{"/a/line\nbreak"}},
		"expression":         {"/dev/(video0|null)*", nil},
		"plus":               {"/dev/video0+*", nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := h.find(test.pattern)
			slices.Sort(got)
			if err != nil || !slices.Equal(got, test.want) {
				t.Errorf("%s: got (%q, %v), want %q", test.pattern, got, err, test.want)
			}
		})
	}

	t.Run("invalid", func(t *testing.T) {
		const want = "the pattern /dev/[z-a] is invalid"
		if got, err := h.find("/dev/[z-a]"); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("got (%q, %v), want the error %q", got, err, want)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can read every directory")
		}
		h := newHost(t, "/secret/file", "/open/file")
		if err := os.Chmod(h.root+"/secret", 0o100); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(h.root+"/secret", 0o700) })
		got, err := h.find("/*/*")
		if err != nil || !slices.Equal(got, []string{"/open/file"}) {
			t.Errorf("got (%q, %v)", got, err)
		}
	})
}

func TestTrace(t *testing.T) {
	h := newHost(t,
		"/usr/bin/tool", "/bin -> usr/bin", "/absolute -> /bin/tool", "/a/b/absolute -> /usr", "/a/b/up -> ../../bin", "/a/b/beyond -> ../../../../usr", "/loop -> loop",
		"/dangling -> missing/file", "/self -> .", "/proc/", "/mounts -> /proc/self/mounts", "/proc-parent -> /proc/../bin", "/root -> /",
	)
	h.replaced = []string{"/etc/resolv.conf"}
	for name, test := range map[string]struct {
		path, want string
		links      []link
	}{
		"file":         {"/usr/bin/tool", "/usr/bin/tool", nil},
		"root":         {"/", "/", nil},
		"missing":      {"/usr/missing", "", nil},
		"link":         {"/bin", "/usr/bin", []link{{"/bin", "usr/bin"}}},
		"below link":   {"/bin/tool", "/usr/bin/tool", []link{{"/bin", "usr/bin"}}},
		"chain":        {"/absolute", "/usr/bin/tool", []link{{"/absolute", "/bin/tool"}, {"/bin", "usr/bin"}}},
		"to directory": {"/a/b/absolute/bin", "/usr/bin", []link{{"/a/b/absolute", "/usr"}}},
		"parent":       {"/a/b/up/tool", "/usr/bin/tool", []link{{"/a/b/up", "../../bin"}, {"/bin", "usr/bin"}}},
		"beyond root":  {"/a/b/beyond", "/usr", []link{{"/a/b/beyond", "../../../../usr"}}},
		"to root":      {"/root", "/", []link{{"/root", "/"}}},
		"same":         {"/self/usr", "/usr", []link{{"/self", "."}}},
		"dangling":     {"/dangling", "", []link{{"/dangling", "missing/file"}}},
		"in proc":      {"/mounts", "/proc/self/mounts", []link{{"/mounts", "/proc/self/mounts"}}},
		"through proc": {"/proc-parent", "/usr/bin", []link{{"/proc-parent", "/proc/../bin"}, {"/bin", "usr/bin"}}},
		"replaced":     {"/etc/resolv.conf", "", nil}, // The directory does not exist.
	} {
		t.Run(name, func(t *testing.T) {
			got, links := h.trace(test.path)
			if got != test.want || !reflect.DeepEqual(links, test.links) {
				t.Errorf("%s: got (%q, %q), want (%q, %q)", test.path, got, links, test.want, test.links)
			}
		})
	}
	t.Run("loop", func(t *testing.T) {
		if got, links := h.trace("/loop"); got != "" || len(links) != maxLinks+1 {
			t.Errorf("got (%q, %q)", got, links)
		}
	})
	t.Run("replaced link", func(t *testing.T) {
		h := newHost(t, "/etc/resolv.conf -> /run/missing")
		h.replaced = []string{"/etc/resolv.conf"}
		if got, links := h.trace("/etc/resolv.conf"); got != "/etc/resolv.conf" || links != nil {
			t.Errorf("got (%q, %q)", got, links)
		}
	})
}
