package gui

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/sandbox"
)

func TestUserConfiguration(t *testing.T) {
	home := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		path = filepath.Join(home, path)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(content), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string, uid int, configHome string, want map[string][]string) {
		t.Helper()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", configHome)
		n := &nested{Display: &Display{Settings: Settings{Owner: sandbox.Account{UID: uid, GID: uid}}}}
		if got, err := n.userConfiguration(); err != nil || got == nil || len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q (%v), want %q", name, got, err, want)
		}
	}
	check("no configuration", 1000, "", nil)
	// Each option contains the names of the files that set it. The last one determines the value.
	write(".config/xpra/conf.d/50_b.conf", "a_b=b\nb=b\nb_main=b")
	write(".config/xpra/conf.d/40_a.conf", "a_b=a\na=a\na_main=a\na_main=a again\n")
	write(".config/xpra/conf.d/60_c.conf~", "backup=yes")
	write(".config/xpra/xpra.conf", "a_main=main\nb_main=main\nb_main=main again\nmain_old=main\nbind-tcp=192.0.2.1:10000\nregister=x\nsessions-dir=/x")
	write(".xpra/xpra.conf", "main_old=old\n")
	write("other/xpra/xpra.conf", "other=yes\nmain_old=other\n")
	if err := os.MkdirAll(filepath.Join(home, ".xpra/conf.d/directory.conf"), 0o700); err != nil {
		t.Fatal(err)
	}
	check("usual files", 1000, "", map[string][]string{
		"a": {"a"}, "b": {"b"}, "a_b": {"b"}, "a_main": {"main"}, "b_main": {"main", "main again"}, "main_old": {"old"},
	})
	check("another directory", 1000, filepath.Join(home, "other"), map[string][]string{"other": {"yes"}, "main_old": {"old"}})
	check("root", 0, "", nil)

	write(".xpra/xpra.conf", strings.Repeat("x", maxFile+1))
	n := &nested{Display: &Display{Settings: Settings{Owner: sandbox.Account{UID: 1000, GID: 1000}}}}
	if _, err := n.userConfiguration(); err == nil || !strings.Contains(err.Error(), "/.xpra/xpra.conf has more than ") {
		t.Errorf("got the error %v for a huge file", err)
	}
}

func TestParseConfiguration(t *testing.T) {
	for content, want := range map[string]map[string][]string{
		"": {},
		"clipboard = no\n\n  # comment = yes\n!other = yes\n\t opengl=yes \r\ndpi = 96\rborder=red,2": {
			"clipboard": {"no"}, "opengl": {"yes"}, "dpi": {"96"}, "border": {"red,2"},
		},
		"encodings = rgb\nencodings = png\nstart = a=b\nstart =\n": {"encodings": {"rgb", "png"}, "start": {"a=b", ""}},
		"xvfb = Xvfb \\\n  -screen 0\\\n# comment\n\n -noreset\ndpi = 1": {
			"xvfb": {"Xvfb  -screen 0 -noreset"}, "dpi": {"1"},
		},
		"# comment \\\nstart = 1\n! comment \\\ntitle = 2":                {"start": {"1"}, "title": {"2"}},
		"no value\n=nothing\n = nothing\nWith Blanks = 1\nstärt = x\nend": {},
		// These lines must not swallow the next one in the new file.
		"title = a\\": {"title": {"a"}}, "title = a \\\\ \\\\": {"title": {"a"}},
	} {
		if got := parseConfiguration(content); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %q, want %q", content, got, want)
		}
	}
}

func TestWriteConfiguration(t *testing.T) {
	disableUmask(t)
	directory := t.TempDir()
	settings := map[string][]string{"title": {"own"}, "start": {"first", "second"}, "encodings": {"rgb", "png"}, "opengl": {"no"}}
	original := maps.Clone(settings)
	if err := writeConfiguration(directory, settings, []option{{"start", ""}, {"title", "@title@ (pallium)"}, {"tray", "no"}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "xpra.conf")
	content, err := os.ReadFile(path)
	// Every option of pallium has only a single value. Several ones would form a list.
	want := "encodings = rgb\nencodings = png\nopengl = no\nstart = \ntitle = @title@ (pallium)\ntray = no\n"
	if err != nil || string(content) != want {
		t.Errorf("got %q (%v), want %q", content, err, want)
	}
	if info, err := os.Stat(path); err != nil || info.Mode() != 0o600 {
		t.Errorf("got the mode %v (%v)", info.Mode(), err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 1 {
		t.Errorf("got the files %v (%v)", entries, err)
	}
	if !reflect.DeepEqual(settings, original) { // They are also for the other part.
		t.Errorf("the settings have changed to %q", settings)
	}
}

func TestOptions(t *testing.T) {
	for name, options := range map[string][]option{
		"server": slices.Concat(commonOptions, serverOptions), "client": slices.Concat(commonOptions, clientOptions),
	} {
		names := make(map[string]bool)
		var content strings.Builder
		for _, o := range options {
			if names[o.name] {
				t.Errorf("the %s has two values for the option %s", name, o.name)
			}
			names[o.name] = true
			content.WriteString(o.name + "=" + o.value + "\n")
		}
		got := parseConfiguration(content.String())
		for _, o := range options {
			if !slices.Equal(got[o.name], []string{o.value}) {
				t.Errorf("the %s finds the values %q for the option %+v", name, got[o.name], o)
			}
		}
	}
}
