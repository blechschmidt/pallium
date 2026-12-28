package sandbox

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
)

const arrow = " -> "

// newHost returns a host with the given files. The path of a directory ends with a slash, and a symbolic link consists of its
// path, an arrow, and its text.
func newHost(t *testing.T, files ...string) host {
	t.Helper()
	h := host{root: t.TempDir()}
	writeFiles(t, h, files...)
	return h
}

func writeFiles(t *testing.T, h host, files ...string) {
	t.Helper()
	for _, file := range files {
		name, text, isLink := strings.Cut(file, arrow)
		path := filepath.Join(h.root, name)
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
			search := lookup{host: h}
			got, err := search.find("/", splitPath(test.pattern), test.pattern)
			slices.Sort(got)
			if err != nil || !slices.Equal(got, test.want) || len(search.failures) > 0 {
				t.Errorf("%s: got (%q, %v), want %q; failures: %v", test.pattern, got, err, test.want, search.failures)
			}
		})
	}

	t.Run("invalid", func(t *testing.T) {
		const want = "the pattern /dev/[z-a] is invalid"
		if got, err := (&lookup{host: h}).find("/dev", []string{"[z-a]"}, "/dev/[z-a]"); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("got (%q, %v), want the error %q", got, err, want)
		}
	})
	t.Run("in a directory", func(t *testing.T) { // Its path is not a pattern.
		h := newHost(t, "/*/file", "/x/file")
		if got, err := (&lookup{host: h}).find("/*", []string{"f*"}, "/data/f*"); err != nil || !slices.Equal(got, []string{"/*/file"}) {
			t.Errorf("got (%q, %v)", got, err)
		}
	})
	t.Run("without permission", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can read every directory")
		}
		h := newHost(t, "/unreadable/file", "/closed/directory/file", "/open/file")
		for name, mode := range map[string]fs.FileMode{"/unreadable": 0o100, "/closed": 0o600} {
			if err := os.Chmod(h.root+name, mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(h.root+name, 0o700) })
		}
		for pattern, test := range map[string]struct{ files, failures []string }{
			"/*/*":                    {[]string{"/open/file"}, []string{"/unreadable", "/closed/directory"}},
			"/*/file":                 {[]string{"/open/file", "/unreadable/file"}, []string{"/closed/file"}},
			"/closed/directory/file":  {nil, []string{"/closed/directory/file"}},
			"/closed/directory/":      {nil, []string{"/closed/directory"}},
			"/unreadable/**/file":     {[]string{"/unreadable/file"}, []string{"/unreadable"}},
			"/closed/**/file":         {nil, []string{"/closed/directory", "/closed/file"}},
			"/open/file/below/a/file": {},
		} {
			search := lookup{host: h}
			files, err := search.find("/", splitPath(pattern), pattern)
			slices.Sort(files)
			var failures []string
			for _, failure := range search.failures {
				if failures = append(failures, failure.path); !errors.Is(failure.err, fs.ErrPermission) {
					t.Errorf("%s: got the error %v for %s", pattern, failure.err, failure.path)
				}
			}
			if err != nil || !slices.Equal(files, test.files) || !slices.Equal(failures, test.failures) {
				t.Errorf("%s: got (%q, %v) and the failures %q", pattern, files, err, failures)
			}
		}
	})
}

func TestRemainders(t *testing.T) {
	for _, test := range []struct {
		pattern, directory string
		want               []string
	}{
		{"/data/secret", "/data", []string{"secret"}},
		{"/data/secret", "/", []string{"data/secret"}},
		{"/data", "/data", []string{""}},
		{"/data", "/data/secret", nil},
		{"/data/secret", "/dat", nil},
		{"/home/*/.ssh/*", "/home/jane", []string{".ssh/*"}},
		{"/home/*/.ssh", "/home/.jane", nil},
		{"/home/.*/key", "/home/.jane", []string{"key"}},
		{"/**/key", "/home/jane", []string{"**/key"}},
		{"/**/key", "/home/.jane", nil},
		{"/**/jane/**/key", "/home/jane/a", []string{"**/jane/**/key", "**/key"}},
		{"/**/a/b", "/a/a", []string{"**/a/b", "b"}},
		{"/**/**/a", "/a/a", []string{"**/**/a", "**/a", ""}},
		{"/home/**", "/home/jane", []string{"**"}},
		{"/home/jane/**/key", "/home/jane", []string{"**/key"}},
		{"/[ab]/?/c", "/a/b", []string{"c"}},
	} {
		rests, err := remainders(splitPath(test.pattern), splitPath(test.directory))
		var got []string
		for _, rest := range rests {
			got = append(got, strings.Join(rest, "/"))
		}
		if err != nil || !slices.Equal(got, test.want) {
			t.Errorf("%s in %s: got (%q, %v), want %q", test.pattern, test.directory, got, err, test.want)
		}
	}
}

func TestTrace(t *testing.T) {
	h := newHost(t,
		"/usr/bin/tool", "/bin -> usr/bin", "/absolute -> /bin/tool", "/a/b/absolute -> /usr", "/a/b/up -> ../../bin", "/a/b/beyond -> ../../../../usr", "/loop -> loop",
		"/dangling -> missing/file", "/self -> .", "/proc/", "/mounts -> /proc/self/mounts", "/proc-parent -> /proc/../bin", "/root -> /",
		"/through-file -> usr/bin/tool/../tool", "/in-file -> usr/bin/tool/.",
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
		"through file": {"/through-file", "", []link{{"/through-file", "usr/bin/tool/../tool"}}},
		"in file":      {"/in-file", "", []link{{"/in-file", "usr/bin/tool/."}}},
		"file as path": {"/usr/bin/tool/..", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, links := (&lookup{host: h}).trace(test.path)
			if got != test.want || !reflect.DeepEqual(links, test.links) {
				t.Errorf("%s: got (%q, %q), want (%q, %q)", test.path, got, links, test.want, test.links)
			}
		})
	}
	t.Run("loop", func(t *testing.T) {
		if got, links := (&lookup{host: h}).trace("/loop"); got != "" || len(links) != maxLinks+1 {
			t.Errorf("got (%q, %q)", got, links)
		}
	})
	t.Run("replaced link", func(t *testing.T) {
		h := newHost(t, "/etc/resolv.conf -> /run/missing")
		h.replaced = []string{"/etc/resolv.conf"}
		if got, links := (&lookup{host: h}).trace("/etc/resolv.conf"); got != "/etc/resolv.conf" || links != nil {
			t.Errorf("got (%q, %q)", got, links)
		}
	})
}

func TestPermissions(t *testing.T) {
	const user, group, otherGroup = 12345, 12346, 12347
	h := newHost(t, "/closed/", "/group/", "/open/", "/private/")
	own := uint32(os.Getgid()) // the group of the new files
	// The owner cannot write to the last one at the moment, but could change this.
	for name, mode := range map[string]fs.FileMode{"/closed": 0o755, "/group": 0o775, "/open": 0o757, "/private": 0o500} {
		if err := os.Chmod(h.root+name, mode); err != nil {
			t.Fatal(err)
		}
	}
	for name, test := range map[string]struct {
		programs   *netns.User
		changeable []string
	}{
		"root":        {nil, nil},
		"other":       {&netns.User{UID: user, GID: group, Groups: []int{otherGroup}}, []string{"/missing", "/open"}},
		"same group":  {&netns.User{UID: user, GID: int(own)}, []string{"/group", "/missing", "/open"}},
		"other group": {&netns.User{UID: user, GID: group, Groups: []int{otherGroup, int(own)}}, []string{"/group", "/missing", "/open"}},
		"owner":       {&netns.User{UID: os.Getuid(), GID: group}, []string{"/closed", "/group", "/missing", "/open", "/private"}},
	} {
		h.programs = test.programs
		var changeable []string
		for _, directory := range []string{"/closed", "/group", "/missing", "/open", "/private"} {
			if h.canChange(directory) {
				changeable = append(changeable, directory)
			}
		}
		if !slices.Equal(changeable, test.changeable) {
			t.Errorf("%s: the programs can change %q, want %q", name, changeable, test.changeable)
		}
	}

	t.Run("access control list", func(t *testing.T) {
		// This list gives everything to the user, but the permissions only show the maximum for everybody in the list.
		entries := []struct {
			tag, permissions uint16
			id               uint32
		}{{0x01, 7, math.MaxUint32}, {0x02, 7, user}, {0x04, 5, math.MaxUint32}, {0x10, 7, math.MaxUint32}, {0x20, 5, math.MaxUint32}}
		list := binary.LittleEndian.AppendUint32(nil, 2) // the version of the format
		for _, entry := range entries {
			list = binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(list, uint32(entry.tag)|uint32(entry.permissions)<<16), entry.id)
		}
		err := unix.Setxattr(h.root+"/closed", "system.posix_acl_access", list, 0)
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Skip("the file system does not support access control lists")
		}
		if err != nil {
			t.Fatal(err)
		}
		h := h
		h.programs = &netns.User{UID: user, GID: group}
		if !h.canChange("/closed") {
			t.Error("the programs can change a directory because of its access control list")
		}
	})

	if os.Getuid() == 0 {
		// The programs of root on gVisor have access to the files of all users.
		h.programs = &netns.User{}
		if err := os.Chown(h.root+"/private", user, group); err != nil {
			t.Fatal(err)
		}
		if !h.canChange("/private") || !h.canEnter("/private") {
			t.Error("root can change the directory of another user")
		}
		return
	}
	// The kernel answers for the current user.
	system := host{programs: &netns.User{UID: os.Getuid(), GID: os.Getgid()}}
	for directory, want := range map[string]struct{ change, enter bool }{"/usr": {false, true}, "/root": {false, false}, "/tmp": {true, true}, h.root: {true, true}} {
		if change, enter := system.canChange(directory), system.canEnter(directory); change != want.change || enter != want.enter {
			t.Errorf("%s: the current user can change it: %v, can enter it: %v", directory, change, enter)
		}
	}
	// This process does not know what others can access, except for programs of the real root.
	system.programs = &netns.User{UID: user}
	if other := system.canEnter("/root"); !other || (host{}).canEnter("/root") {
		t.Error("the answer for other users is wrong")
	}
}
