package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/logging"
)

// complete returns what Bash offers for the last of the words. The home directory contains the profiles "tor", "two words",
// "vpn" and `it's \ "$5"`. The definition is that of a further function, which calls the completion if it has the name "caller".
func complete(t *testing.T, definition string, words ...string) []string {
	t.Helper()
	script, err := filepath.Abs("../../extra/completions/bash/pallium")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "--norc", "-c", `source "$1"; shift; caller() { _pallium; }; `+definition+`
		COMP_WORDS=("$@") COMP_CWORD=$(($# - 1))
		caller; for reply in "${COMPREPLY[@]}"; do echo "$reply"; done`, "bash", script)
	cmd.Args = append(cmd.Args, words...)
	cmd.Dir = t.TempDir()
	home := filepath.Join(cmd.Dir, "home")
	cmd.Env = append(os.Environ(), "HOME="+home)
	for _, name := range []string{
		"home/.config/pallium/profiles/tor.json", "home/.config/pallium/profiles/two words.yaml", "home/.config/pallium/profiles/two words.json",
		"home/.config/pallium/profiles/vpn.yml", "home/.config/pallium/profiles/it's \\ \"$5\".json",
		"home/.config/pallium/profiles/it's \\ \"$5\".yml", "home/.config/pallium/profiles/notes.txt", "file", "directory/file",
	} {
		path := filepath.Join(cmd.Dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%q: %v\n%s", words, err, out)
	}
	replies := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	slices.Sort(replies)
	if len(replies) == 1 && replies[0] == "" {
		return nil
	}
	return replies
}

// TestCompletion compares the completion for Bash with the definitions of the commands.
func TestCompletion(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip(err)
	}
	expect := func(want []string, words ...string) {
		t.Helper()
		words = append([]string{"pallium"}, words...)
		if got := complete(t, "", words...); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
			t.Errorf("%q: got %q, want %q", words, got, want)
		}
	}
	optionNames := func(s *syntax) (names []string) {
		for _, option := range s.allOptions() {
			if names = append(names, "--"+option.long); option.short != "" && option.long != "help" {
				names = append(names, "-"+option.short)
			}
		}
		return names
	}

	var level, selected string
	var rest []string
	general := mainSyntax(&level, &selected, &rest)
	expect(optionNames(general), "-")
	var names []string
	for _, c := range commands() {
		names = append(names, c.name)
		expect(optionNames(c.syntax()), c.name, "-")
		// An option with a value consumes the next word.
		for _, option := range c.options {
			if option.value != "" && option.long != "from" && option.long != "to" && option.long != "pid-file" {
				expect(nil, c.name, "--"+option.long, "")
			}
		}
	}
	expect(names, "")
	expect([]string{"list", "licenses"}, "li")
	expect(names, "--loglevel", "DEBUG", "")
	expect(logging.LevelNames(), "--loglevel", "")
	expect([]string{"WARNING"}, "--loglevel", "=", "WARN")

	if os.Getuid() == 0 {
		t.Skip("the directory with the profiles of root cannot be replaced")
	}
	profiles, files := []string{"tor", `two\ words`, "vpn", `it\'s\ \\\ \"\$5\"`}, []string{"file", "directory", "home"}
	for _, test := range []struct {
		want  []string
		words []string
	}{
		{profiles, []string{"run", ""}},
		{[]string{"tor", `two\ words`}, []string{"run", "t"}},
		{[]string{`two\ words`}, []string{"run", `two\ w`}},
		{[]string{"two words"}, []string{"run", `"two w`}},
		{[]string{"two words"}, []string{"run", `'two w`}},
		{[]string{"tor", "two words", "vpn", `it's \\ \"\$5\"`}, []string{"run", `"`}},
		{[]string{"tor", "two words", "vpn"}, []string{"run", "'"}},
		{nil, []string{"run", "x"}},
		{profiles, []string{"--loglevel", "=", "DEBUG", "shell", "-r", "--quiet", ""}},
		{profiles, []string{"exec", "--pid-file", "file", "-s", "1", "--root", ""}},
		{profiles, []string{"exec", "-rs", "1", ""}},
		{profiles, []string{"exec", "-s1", ""}},
		{profiles, []string{"exec", "--sess", "1", "--namespace", "=", "-1", ""}},
		{profiles, []string{"stop", "--", ""}},
		{nil, []string{"stop", "--", "-"}},
		{nil, []string{"stop", "tor", ""}},
		{[]string{"./directory", "./file", "./home"}, []string{"run", "./"}},
		{files, []string{"run", "--pid-file", ""}},
		{[]string{"directory/file"}, []string{"run", "--pid-file", "directory/"}},
		{profiles, []string{"cp", "--from", ""}},
		{[]string{"vpn"}, []string{"cp", "--from", "tor", "--to", "=", "v"}},
		{profiles, []string{"mv", "--to", "="}},
		{files, []string{"cp", ""}},
		{files, []string{"cp", "-r", "--from", "tor", "a", ""}},
		{files, []string{"mv", "a", ""}},
		{nil, []string{"mv", "a", "b", ""}},
		{nil, []string{"list", ""}},
		{nil, []string{"debug", "--pyshell", ""}},
		{nil, []string{"unknown", ""}},
		// Everything after the profile belongs to the other program.
		{[]string{"mktemp"}, []string{"exec", "tor", "mktem"}},
		{[]string{"mktemp"}, []string{"exec", "tor", "--", "mktem"}},
		{files, []string{"exec", "tor", "ls", ""}},
		{nil, []string{"exec", "tor", "ls", "--"}},
	} {
		expect(test.want, test.words...)
	}

	// With the option failglob, a pattern that no file matches is an error. There may be no profiles in YAML format.
	const onlyJSON = "rm home/.config/pallium/profiles/*.y*ml; shopt -s failglob;"
	if got := complete(t, onlyJSON, "pallium", "run", "t"); !slices.Equal(got, []string{"tor", `two\ words`}) {
		t.Errorf("without profiles in YAML format: got %q", got)
	}

	// The completion for other programs comes from the package bash-completion.
	const offset = `_command_offset() { COMPREPLY=("$1"); };`
	if got := complete(t, offset, "pallium", "exec", "-r", "tor", "ls", ""); !slices.Equal(got, []string{"4"}) {
		t.Errorf("the other program starts with the word %q", got)
	}
	// Programs that sudo starts use the profiles of root.
	for _, name := range []string{"_sudo", "_comp_cmd_sudo"} {
		definition := name + "() { _pallium; }; caller() { " + name + "; };"
		if got := complete(t, definition, "pallium", "run", ""); slices.Contains(got, `two\ words`) {
			t.Errorf("%s: got the profiles of the user: %q", name, got)
		}
		if got := complete(t, definition, "pallium", "ru"); !slices.Equal(got, []string{"run"}) {
			t.Errorf("%s: got the commands %q", name, got)
		}
	}
}
