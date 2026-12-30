package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/extra/licensing"
	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/session"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

type result struct {
	status         int
	stdout, stderr string
}

// pallium runs pallium in the current process.
func pallium(args ...string) result {
	var stdout, stderr strings.Builder
	status := Main(args, &stdout, &stderr)
	return result{status, stdout.String(), stderr.String()}
}

// newUser gives the current process empty directories for profiles and sessions, and returns the one for profiles.
func newUser(t *testing.T) (dirs config.Dirs, profiles string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("the directories of root cannot be replaced")
	}
	home, runtimeDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	dirs, err := config.FindDirs()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirs.Profiles(), 0o700); err != nil {
		t.Fatal(err)
	}
	return dirs, dirs.Profiles()
}

// writeProfile creates a profile in JSON format, unless the name contains the extension of another one.
func writeProfile(t *testing.T, directory, name, content string) string {
	t.Helper()
	if filepath.Ext(name) == "" {
		name += ".json"
	}
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// captureLog runs pallium and returns the log messages.
func captureLog(t *testing.T, args ...string) string {
	t.Helper()
	original := os.Stderr
	defer func() { os.Stderr = original }()
	file, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	os.Stderr = file
	pallium(args...)
	content, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// addSession creates the files of a session that seems to run until the end of the test.
func addSession(t *testing.T, dirs config.Dirs, profile string, index int) {
	t.Helper()
	runtimeDir, err := dirs.Runtime()
	if err != nil {
		t.Fatal(err)
	}
	location := config.FileLocation(profile)
	directory := string(session.NewProfileDir(runtimeDir, dirs.SharedLocation(location)).Session(index))
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := sysutil.OpenLocked(t.Context(), filepath.Join(directory, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	encoded, err := json.Marshal(location)
	if err != nil {
		t.Fatal(err)
	}
	state := `{"pid": 11, "profile": ` + string(encoded) + `, "chain": [{"netns": {"pid": 12, "fd": "/proc/12/ns/net", "etc": "/run/etc/0"}},
		{"netns": {"pid": 13, "fd": "/proc/13/ns/net", "etc": "/run/etc/1"}}]}`
	if err := os.WriteFile(filepath.Join(directory, "state"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r result) expect(t *testing.T, status int, stdout, stderr string) {
	t.Helper()
	if r.status != status || r.stdout != stdout || r.stderr != stderr {
		t.Errorf("got the exit status %d, the output\n%s\nand the errors\n%s\nwant %d,\n%s\nand\n%s", r.status, r.stdout, r.stderr, status, stdout, stderr)
	}
}

func TestCommandLine(t *testing.T) {
	_, profiles := newUser(t)
	help := mainSyntax(nil, nil, nil).help()

	t.Run("no command", func(t *testing.T) {
		pallium().expect(t, 1, help, "")
		pallium("--loglevel", "ERROR").expect(t, 1, help, "")
	})
	t.Run("help", func(t *testing.T) {
		pallium("--help").expect(t, 0, help, "")
		pallium("-h", "run").expect(t, 0, help, "")
		for _, c := range commands() {
			pallium(c.name, "-h").expect(t, 0, c.syntax().help(), "")
			if !strings.Contains(help, "    "+c.name+" ") || !strings.Contains(help, c.help) {
				t.Errorf("the help does not mention the command %s", c.name)
			}
		}
	})
	t.Run("usage error", func(t *testing.T) {
		usage := mainSyntax(nil, nil, nil).usage()
		pallium("start").expect(t, 2, "", usage+"\npallium: error: argument <command>: invalid choice: 'start' "+
			"(choose from run, shell, stop, exec, cp, mv, list, debug, licenses)\n")
		pallium("--session", "1", "run", "p").expect(t, 2, "", usage+"\npallium: error: argument <command>: invalid choice: '1' "+
			"(choose from run, shell, stop, exec, cp, mv, list, debug, licenses)\n")
		pallium("run").expect(t, 2, "", runCommand().syntax().usage()+"\npallium run: error: the following arguments are required: <config>\n")
		pallium("stop", "--session", "x", "p").expect(t, 2, "", stopCommand().syntax().usage()+
			"\npallium stop: error: argument -s/--session: invalid number: 'x'\n")
	})
	t.Run("loglevel", func(t *testing.T) {
		writeProfile(t, profiles, "camera", `{"sandbox": {"gvisor": true, "paths": {"whitelist": ["/dev/video0"]}}}`)
		for _, args := range [][]string{nil, {"--loglevel", "DEBUG"}, {"--loglevel=INFO"}, {"--log", "WARNING"}} {
			if log := captureLog(t, append(args, "run", "camera")...); !strings.Contains(log, " WARNING ") || !strings.Contains(log, "/dev/video0") {
				t.Errorf("%v: got the log %q, want a warning", args, log)
			}
		}
		for _, level := range []string{"ERROR", "CRITICAL"} {
			if log := captureLog(t, "--loglevel", level, "run", "camera"); log != "" {
				t.Errorf("%s: got the log %q", level, log)
			}
		}
		// Names of levels have to be written in capital letters, and the option comes before the command.
		if r := pallium("--loglevel", "debug", "list"); r.status != 2 || !strings.Contains(r.stderr, "argument --loglevel: invalid choice: 'debug'") {
			t.Errorf("got %+v", r)
		}
		if r := pallium("list", "--loglevel", "DEBUG"); r.status != 2 || !strings.Contains(r.stderr, "unrecognized arguments: --loglevel DEBUG") {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("user error", func(t *testing.T) {
		missing := filepath.Join(profiles, "missing.json")
		invalid := writeProfile(t, profiles, "invalid", `{"network": {"chain": {}}}`)
		malformed := writeProfile(t, profiles, "malformed", "{")
		misspelled := writeProfile(t, profiles, "misspelled", `{"sandbx": {"gvisor": true}}`)
		writeProfile(t, profiles, "stopped", "{}")
		writeProfile(t, profiles, "both", "{}")
		both := writeProfile(t, profiles, "both.yaml", "run:\n  quiet: yes\n")
		noFile := `cannot find the profile: there is no file missing\.yml, missing\.yaml or missing\.json in ` + profiles
		for _, test := range []struct {
			args []string
			err  string // a regular expression
		}{
			{args: []string{"run", "missing"}, err: noFile},
			{args: []string{"exec", "--one-shot", "missing", "true"}, err: noFile},
			{args: []string{"run", missing}, err: "cannot read the profile: open " + missing + ": no such file or directory"},
			{args: []string{"run", "invalid"}, err: "invalid profile " + invalid + ": network.chain: .*"},
			{args: []string{"exec", "--one-shot", "malformed", "true"}, err: "invalid profile " + malformed + ": .*"},
			{args: []string{"run", "misspelled"}, err: "invalid profile " + misspelled + ": sandbx: unknown property .*"},
			{args: []string{"run", "both"}, err: "invalid profile " + both + ": run\\.quiet: must be true or false, not a string"},
			{args: []string{"exec", `{"run": 1}`, "true"}, err: "invalid profile: run: .*"},
			{args: []string{"shell", "{"}, err: "invalid profile: .*"},
			{args: []string{"run", ""}, err: "the name of the profile is empty"},
			{args: []string{"stop", "missing"}, err: noFile},
			{args: []string{"stop", missing}, err: "cannot find the profile: stat " + missing + ": no such file or directory"},
			{args: []string{"stop", "both"}, err: "there is no running session with the index 0"},
			{args: []string{"stop", "stopped"}, err: "there is no running session with the index 0"},
			{args: []string{"shell", "-s", "3", "stopped"}, err: "there is no running session with the index 3"},
			{args: []string{"exec", "missing", "true"}, err: noFile},
			{args: []string{"cp", "/missing", "."}, err: "open /missing: no such file or directory"},
			{args: []string{"cp", "/\x1b[2J", "."}, err: "open /\uFFFD\\[2J: no such file or directory"},
			{args: []string{"mv", "--from", "stopped", "/a", "."}, err: "stopped: there is no running session with the index 0"},
			{args: []string{"cp", "--to", "missing", "/dev/null", "/a"}, err: "missing: " + noFile},
			{args: []string{"cp", "/", "/dev/null"}, err: "/ is a directory, which can only be copied recursively"},
		} {
			got := pallium(test.args...)
			want := regexp.MustCompile("^Error: " + test.err + "\n$")
			if got.status != 1 || got.stdout != "" || !want.MatchString(got.stderr) {
				t.Errorf("%q: got %+v, want the exit status 1 and an error that matches %s", test.args, got, want)
			}
		}
	})
	t.Run("exec without command", func(t *testing.T) {
		for _, args := range [][]string{{"exec", "missing"}, {"exec", "{}", "--"}} {
			pallium(args...).expect(t, 1, "", "Command required.\n")
		}
	})
}

// TestIgnoredFiles checks that the user gets to know why changes to a file have no effect.
func TestIgnoredFiles(t *testing.T) {
	_, profiles := newUser(t)
	const unsupported = "chain: [{type: ppp}]" // It requires root privileges, so no session starts.
	used := writeProfile(t, profiles, "all.yml", unsupported)
	ignored := writeProfile(t, profiles, "all.yaml", "{}") + ", " + writeProfile(t, profiles, "all", "{}")
	writeProfile(t, profiles, "quiet.yaml", unsupported+"\nrun: {quiet: true}")
	writeProfile(t, profiles, "quiet", "{}")
	single := writeProfile(t, profiles, "single.yaml", unsupported)

	message := `There are several files for this profile, but only one has an effect. used="` + used + `" ignored="` + ignored + "\"\n"
	for _, args := range [][]string{{"run", "all"}, {"exec", "--one-shot", "all", "true"}, {"shell", "--one-shot", "all"}} {
		if log := captureLog(t, args...); !strings.Contains(log, " INFO ") || !strings.HasSuffix(log, message) || strings.Count(log, "\n") != 1 {
			t.Errorf("%q: got the log %q, want %q", args, log, message)
		}
	}
	for _, args := range [][]string{
		{"run", "--quiet", "all"}, {"exec", "--one-shot", "--quiet", "all", "true"}, {"run", "quiet"}, {"run", "single"}, {"run", single},
		{"run", used}, {"stop", "all"},
	} {
		if log := captureLog(t, args...); log != "" {
			t.Errorf("%q: got the log %q", args, log)
		}
	}
}

func TestList(t *testing.T) {
	dirs, profiles := newUser(t)
	pallium("list").expect(t, 0, "PROFILE | SESSIONS\n", "")

	first := writeProfile(t, profiles, "ein-längerer-Name", "{}")
	writeProfile(t, profiles, "invalid", "{") // It could have been valid when the session started.
	last := writeProfile(t, profiles, "z", "{}")
	writeProfile(t, profiles, ".hidden", "{}")
	if err := os.WriteFile(filepath.Join(profiles, "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{10, 0, 2} {
		addSession(t, dirs, last, index)
	}
	addSession(t, dirs, first, 1)
	// The files can have changed since the start of the sessions.
	writeProfile(t, profiles, "z.yml", "{}")
	writeProfile(t, profiles, "z.yaml", "{}")
	if err := os.Rename(first, writeProfile(t, profiles, "ein-längerer-Name.yaml", "")); err != nil {
		t.Fatal(err)
	}
	addSession(t, dirs, writeProfile(t, profiles, "yaml.yml", "{}"), 3)
	pallium("list").expect(t, 0, `PROFILE           | SESSIONS
ein-längerer-Name | 1
invalid           | `+`
yaml              | 3
z                 | 0, 2, 10
`, "")

	if err := os.RemoveAll(filepath.Dir(profiles)); err != nil {
		t.Fatal(err)
	}
	pallium("list").expect(t, 0, "PROFILE | SESSIONS\n", "")
}

func TestLicenses(t *testing.T) {
	newUser(t)
	output := pallium("licenses")
	if output.status != 0 || output.stderr != "" {
		t.Errorf("got the exit status %d and the error %q", output.status, output.stderr)
	}
	names := map[string]bool{}
	for _, license := range licensing.All() {
		names[license.Name] = true
		want := "=== BEGIN " + license.Name + " ===\n\n" + strings.TrimRight(license.Text, "\n") + "\n\n=== END " + license.Name + " ===\n"
		if len(license.Text) < 1000 || !strings.Contains(output.stdout, want) {
			t.Errorf("the output does not contain the text of %s", license.Name)
		}
	}
	// Some licenses must be part of every copy of the program.
	info, ok := debug.ReadBuildInfo()
	if !ok || len(info.Deps) == 0 {
		t.Fatal("cannot determine the modules in this program")
	}
	for _, module := range info.Deps {
		if want := licensing.OfModule(module.Path); !names[want] {
			t.Errorf("there is no license %s for the module %s", want, module.Path)
		}
	}
}

func TestDebug(t *testing.T) {
	dirs, profiles := newUser(t)
	secret := writeProfile(t, profiles, "secret", `{"network": {"chain": [
		{"type": "socks", "address": "192.0.2.1:1080", "username": "anna", "password": "Rosebud"},
		{"type": "script", "path": "/bin/setup", "TOKEN": "Rosebud", "dns": ["tcp://192.0.2.53"]},
		{"type": "tor", "tor_args": ["--Socks5ProxyPassword", "Rosebud"]}
	]}, "run": {"command": ["curl", "--user", "anna:Rosebud", "https://example.com"]}}`)
	writeProfile(t, profiles, "invalid", "{")
	writeProfile(t, profiles, "secret.yaml", "chain: [") // The session has started before.
	addSession(t, dirs, secret, 1)

	report := pallium("debug")
	rows := regexp.MustCompile(` +\|`).ReplaceAllString(report.stdout, " |") // The width depends on the kernel.
	for _, want := range []string{
		"version | ", "kernel | Linux ", "profiles | " + profiles + "\n", "IP versions | IPv4", "slirp4netns | ",
		"session | secret, index 1, supervisor 11\n",
	} {
		if report.status != 0 || !strings.Contains(rows, want) {
			t.Errorf("got %+v, want %q", report, want)
		}
	}

	t.Run("pyshell", func(t *testing.T) {
		console := func(input string) result {
			t.Helper()
			original := os.Stdin
			defer func() { os.Stdin = original }()
			var writer *os.File
			var err error
			if os.Stdin, writer, err = os.Pipe(); err != nil {
				t.Fatal(err)
			}
			defer os.Stdin.Close()
			if _, err := writer.WriteString(input); err != nil {
				t.Fatal(err)
			}
			writer.Close()
			return pallium("debug", "--pyshell")
		}
		if got := console("system"); got != report {
			t.Errorf("got %+v, want %+v", got, report)
		}
		console("\n  \nprofiles\n").expect(t, 0, `PROFILE | SESSIONS | MISTAKES
invalid |          | invalid profile `+profiles+`/invalid.json: invalid JSON in line 1, column 2: unexpected EOF
secret  | 1        | invalid profile `+profiles+`/secret.yaml: invalid YAML in line 2, column 1: did not find expected node content; a string that starts with ",", "]" or "}" needs quotes
`, "")
		console("session secret 1\nexit\nunknown").expect(t, 0, `The supervisor has the process ID 11.
HOP | INIT PROCESS | NETWORK NAMESPACE | CHANGES TO /ETC
0   | 12           | /proc/12/ns/net   | /run/etc/0
1   | 13           | /proc/13/ns/net   | /run/etc/1
`, "")

		if err := os.Remove(filepath.Join(profiles, "secret.yaml")); err != nil {
			t.Fatal(err)
		}
		profile := console("profile secret")
		for _, want := range []string{
			"Network.Chain[0]: socks\n", "Network.Chain[0].Address: 192.0.2.1:1080\n", "Network.Chain[0].Username: \"anna\"\n",
			"Network.Chain[0].Password: hidden\n", `Network.Chain[1].Variables: ["TOKEN"] with hidden values` + "\n",
			"Network.Chain[1].DNS[0]: tcp://192.0.2.53\n", "Network.Chain[0].DNS: default\n", "Network.Bridge: none\n",
			"Network.Chain[1].Command: \"/bin/setup\", hidden arguments: 0\n", "Network.Chain[2].Args: hidden arguments: 2\n",
			"Run.Command: \"curl\", hidden arguments: 3\n",
		} {
			if !strings.Contains(profile.stdout, want) {
				t.Errorf("got %+v, want %q", profile, want)
			}
		}
		if profile.status != 0 || strings.Contains(profile.stdout, "Rosebud") {
			t.Errorf("got %+v", profile)
		}

		help := console("help")
		for _, c := range consoleCommands() {
			if !strings.Contains(help.stdout, "\n"+strings.TrimSpace(c.name+" "+c.arguments)+" ") || !strings.Contains(help.stdout, "| "+c.help+"\n") {
				t.Errorf("the help does not explain the command %s", c.name)
			}
		}

		const usage = "Error: unknown command, or wrong number of arguments; \"help\" shows all commands\n"
		for _, line := range []string{"unknown", "profile", "profile secret 1", "session", "session secret x", "session secret 1 2", "help help"} {
			console(line).expect(t, 1, "", usage)
		}
		console("session secret").expect(t, 1, "", "Error: there is no running session with the index 0\n")
		console("unknown\nsession secret 1").expect(t, 0, console("session secret 1").stdout, usage) // Only the last command counts.
	})
}
