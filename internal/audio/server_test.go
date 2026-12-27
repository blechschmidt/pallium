package audio

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/sandbox"
)

func TestParseAddresses(t *testing.T) {
	socket := func(path string) address { return address{"unix", path} }
	for text, want := range map[string][]address{
		"unix:/run/a/native":               {socket("/run/a/native")},
		"/run/a/native":                    {socket("/run/a/native")},
		"{computer}unix:/a":                {socket("/a")},
		"{0123abc}/a":                      {socket("/a")},
		" /a\t{other}/b  tcp:c ":           {socket("/a"), {"tcp", "c:4713"}},
		"{other}unix:/a tcp4:192.0.2.1:1":  {{"tcp4", "192.0.2.1:1"}},
		"server":                           {{"tcp", "server:4713"}},
		"server:5000":                      {{"tcp", "server:5000"}},
		"tcp6:[2001:db8::1]":               {{"tcp6", "[2001:db8::1]:4713"}},
		"tcp6:[2001:db8::1]:4714":          {{"tcp6", "[2001:db8::1]:4714"}},
		"tcp:localhost:24713 /run/b/other": {{"tcp", "localhost:24713"}, socket("/run/b/other")},
	} {
		if got, err := parseAddresses(text, []string{"computer", "0123abc"}); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: got %v (%v), want %v", text, got, err, want)
		}
	}
	for _, text := range []string{
		"{other}/a", "{computer/a", "unix:a", "unix:", "tcp:", "tcp::1", "a:b", "a:0", "a:65536", "[a]b:1", "a[b]", "[]", "native/socket", "/a server:x",
	} {
		if got, err := parseAddresses(text, []string{"computer"}); err == nil || !strings.HasPrefix(err.Error(), "the environment variable PULSE_SERVER contains ") {
			t.Errorf("%q: got %v and the error %v", text, got, err)
		}
	}
}

func TestIdentity(t *testing.T) {
	name, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if got := identity(); !slices.Contains(got, name) || slices.ContainsFunc(got, func(s string) bool { return s == "" || strings.TrimSpace(s) != s }) {
		t.Errorf("got %q", got)
	}
}

func TestFindAddresses(t *testing.T) {
	home := t.TempDir()
	old := filepath.Join(home, ".config/pulse/0123-runtime")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "native"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	owner := sandbox.Account{UID: 1000}
	const usual, system = "/run/user/1000/pulse/native", "/run/pulse/native"
	for name, test := range map[string]struct {
		env  []string
		want []string
	}{
		"nothing":             {nil, []string{usual, system}},
		"usual directory":     {[]string{"XDG_RUNTIME_DIR=/run/user/1000"}, []string{usual, system}},
		"another directory":   {[]string{"XDG_RUNTIME_DIR=/tmp/x"}, []string{"/tmp/x/pulse/native", usual, system}},
		"without a directory": {[]string{"HOME=" + home}, []string{usual, old + "/native", system}},
		"own directory":       {[]string{"PULSE_RUNTIME_PATH=/tmp/p", "XDG_RUNTIME_DIR=/tmp/x"}, []string{"/tmp/p/native", "/tmp/x/pulse/native", usual, system}},
		"server":              {[]string{"PULSE_SERVER=/tmp/s", "XDG_RUNTIME_DIR=/tmp/x", "HOME=" + home}, []string{"/tmp/s"}},
	} {
		got, err := findAddresses(test.env, owner)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		var paths []string
		for _, a := range got {
			paths = append(paths, a.String())
			if !a.isLocal() {
				t.Errorf("%s: %v is not local", name, a)
			}
		}
		if !slices.Equal(paths, test.want) {
			t.Errorf("%s: got %q, want %q", name, paths, test.want)
		}
	}
	if _, err := findAddresses([]string{"PULSE_SERVER=a:b"}, owner); err == nil {
		t.Error("an invalid address is no error")
	}
}

func TestReadCookie(t *testing.T) {
	directory := t.TempDir()
	cookie := func(b byte) []byte { return bytes.Repeat([]byte{b}, cookieSize) }
	write := func(path string, content []byte) {
		t.Helper()
		path = filepath.Join(directory, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want []byte, env ...string) {
		t.Helper()
		if got := readCookie(append(env, "HOME="+directory)); !bytes.Equal(got, want) {
			t.Errorf("%q: got %.10q, want %.10q", env, got, want)
		}
	}
	check(nil)
	write(".pulse-cookie", cookie('a'))
	check(cookie('a'))
	write(".config/pulse/cookie", cookie('b'))
	check(cookie('b'))
	write("other/pulse/cookie", cookie('c'))
	check(cookie('c'), "XDG_CONFIG_HOME="+directory+"/other")
	write("own", cookie('d'))
	check(cookie('d'), "PULSE_COOKIE="+directory+"/own")
	// Whatever is wrong with a file, the next one counts.
	write("short", cookie('e')[1:])
	write("long", append(cookie('e'), 'e'))
	for _, name := range []string{"missing", "short", "long", "."} {
		check(cookie('b'), "PULSE_COOKIE="+filepath.Join(directory, name))
	}
}
