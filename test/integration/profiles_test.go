package integration

import (
	"cmp"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The following tests check how pallium finds a profile and the files of its sessions, and what it says about mistakes in a profile.
// The unit tests of the packages config and cli cover more cases, but not the program as a whole.

func TestProfiles(t *testing.T) {
	// Each of these profiles prints another text.
	profile := func(text string) string { return fmt.Sprintf(`{"run": {"command": ["echo", %q]}}`, text) }

	t.Run("paths", func(t *testing.T) {
		directory := "/etc/pallium/profiles"
		if !privileged() {
			directory = os.Getenv("HOME") + "/.config/pallium/profiles"
		}
		if path := addProfile(t, "selected", profile("by name")); path != directory+"/selected.json" {
			t.Fatalf("the profile is in the file %s, want the directory %s", path, directory)
		}
		current := t.TempDir()
		t.Chdir(current)
		if err := os.Mkdir("other", 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, "selected.json", profile("in the current directory"))
		writeFile(t, "other/selected", profile("in another directory"))
		writeFile(t, "other/profile.txt", "# This is YAML.\nrun:\n  command: [echo, in YAML format]\n")
		for argument, want := range map[string]string{
			"selected": "by name", "./selected.json": "in the current directory", "other/selected": "in another directory",
			current + "/other/../selected.json": "in the current directory", directory + "/selected.json": "by name",
			"other/profile.txt": "in YAML format",
		} {
			pallium(t, "run", argument).expect(t, 0, want+"\n", "")
			pallium(t, "exec", "--one-shot", argument, "echo", argument).expect(t, 0, argument+"\n", "")
		}
		// Without a slash, this is not a path.
		pallium(t, "run", "selected.json").expect(t, 1, "", "Error: cannot find the profile: there is no file selected.json.yml, "+
			"selected.json.yaml or selected.json.json in "+directory+"\n")
		pallium(t, "run", "./missing.json").expect(t, 1, "",
			"Error: cannot read the profile: open "+current+"/missing.json: no such file or directory\n")
		pallium(t, "run", "").expect(t, 1, "", "Error: the name of the profile is empty\n")
	})

	t.Run("formats", func(t *testing.T) {
		// Each file takes precedence over those before it. Its path selects it in any case.
		var files []string
		for _, file := range []struct{ extension, content string }{
			{".json", `{"sandbox": {"hostname": ".json"}, "run": {"command": "hostname"}}`},
			{".yaml", "sandbox:\n  hostname: .yaml # This is a comment.\nrun:\n  command: hostname\n"},
			{".yml", "{sandbox: {hostname: .yml}, run: {command: hostname}}"},
		} {
			files = append(files, addProfile(t, "formats"+file.extension, file.content))
			for _, profile := range append([]string{"formats"}, files...) {
				want := cmp.Or(filepath.Ext(profile), file.extension) + "\n"
				pallium(t, "run", profile).expect(t, 0, want, "")
				pallium(t, "exec", "--one-shot", profile, "hostname").expect(t, 0, want, "")
			}
		}

		// By default, the user gets to know why changes to a file have no effect.
		message := fmt.Sprintf("There are several files for this profile, but only one has an effect. used=%q ignored=%q\n",
			files[2], files[1]+", "+files[0])
		for want, args := range map[bool][]string{true: {"run", "formats"}, false: {"run", "--quiet", "formats"}} {
			got := runCommand(t, exec.Command("pallium", args...), "")
			if got.status != 0 || got.stdout != ".yml\n" || strings.Contains(got.stderr, message) != want {
				t.Errorf("%q: got %+v, want the message %q: %t", args, got, message, want)
			}
		}
	})

	t.Run("yaml", func(t *testing.T) {
		// This profile uses what JSON does not have. The second hop is a copy of the first one with another DNS server.
		path := addProfile(t, "yaml.yaml", `%YAML 1.2
---
network:
  chain:
    - &hop
      type: dummy
      dns: ["2001:db8::53"]
    - <<: *hop
      dns: [192.0.2.53]
sandbox:
  hostname: 'on'
run:
  command: |
    # The shell also gets this line.
    for word in one "2: two"; do
      echo "$word"
    done
    cat /etc/resolv.conf; hostname
    echo ready; exec sleep 1125
`)
		f := startWaiting(t, "yaml")
		if got, want := f.text(), "one\n2: two\nnameserver 192.0.2.53\non\nready\n"; got != want {
			t.Errorf("got the output %q, want %q", got, want)
		}
		// The servers of a hop are for the namespaces behind it, so there are three sets of them.
		if got := len(stateOf(t, path, 0).Chain); got != 3 {
			t.Errorf("the session consists of %d sets of namespaces", got)
		}
		pallium(t, "exec", "--namespace", "1", "yaml", "cat", "/etc/resolv.conf").expect(t, 0, "nameserver 2001:db8::53\n", "")
	})

	t.Run("chain", func(t *testing.T) {
		// The type of a hop does not depend on upper and lower case. Without any hop, there are namespaces nevertheless.
		for properties, want := range map[string]int{
			`"chain": [{"type": "dummy"}, {"type": "DUMMY"}]`: 2, `"network": {"chain": [{"type": "Dummy"}, {"type": "dummy"}]}`: 2,
			`"network": {}`: 1, `"chain": []`: 1,
		} {
			path := addProfile(t, "chain", `{`+properties+`, "run": {"command": "echo ready; exec sleep 1120"}}`)
			f := startWaiting(t, "chain")
			if got := len(stateOf(t, path, 0).Chain); got != want {
				t.Errorf("%s: the session consists of %d hops, want %d", properties, got, want)
			}
			f.end()
		}
	})

	t.Run("default_command", func(t *testing.T) {
		for _, content := range []string{`{}`, `{"run": {}}`, `{"run": {"command": null}}`} {
			addProfile(t, "default", content)
			for variable, want := range map[string]string{"SHELL=/bin/dash": "/bin/dash", "SHELL=": "/usr/bin/sh"} {
				cmd := palliumCommand("run", "default")
				cmd.Env = append(slices.DeleteFunc(os.Environ(), func(entry string) bool { return strings.HasPrefix(entry, "SHELL=") }), variable)
				if got := runCommand(t, cmd, `echo "$0"`+"\n"); got != (outcome{stdout: want + "\n"}) {
					t.Errorf("%s with %s: got %+v, want the shell %s", content, variable, got, want)
				}
			}
		}
	})

	t.Run("path_rules", func(t *testing.T) {
		for _, property := range []string{"paths", "files"} { // two names of the same property
			profile := func(mode string) string {
				return fmt.Sprintf(`{"sandbox": {"virtuser": "$tmp", %q: {%s "bind": [["/extra/os-release", "/etc/os-release"]]}}}`, property, mode)
			}
			// By default, the rules extend those for a virtual user.
			for _, mode := range []string{"", `"mode": "append",`} {
				pallium(t, "exec", profile(mode), "sh", "-c", "ls /home /extra; cmp /etc/os-release /extra/os-release; ls /usr/bin/env").
					expect(t, 0, "/extra:\nos-release\n\n/home:\ntmp\n/usr/bin/env\n", "")
			}
			// Otherwise, they extend an empty file system.
			pallium(t, "exec", profile(`"mode": "base",`), "/usr/bin/true").
				expect(t, 1, "", "Error: cannot start /usr/bin/true: stat /usr/bin/true: no such file or directory\n")
		}
	})
}

// TestRuntimeDirectory checks where pallium keeps the files of its sessions, and who has access to them.
func TestRuntimeDirectory(t *testing.T) {
	const profile = `{"run": {"command": "echo ready; exec sleep 1121"}}`
	// expectDirectory checks that pallium uses a directory if it runs like this.
	expectDirectory := func(t *testing.T, want string, change func(cmd *exec.Cmd)) {
		t.Helper()
		start := func(args ...string) *exec.Cmd {
			cmd := palliumCommand(args...)
			cmd.Env = os.Environ()
			change(cmd)
			return cmd
		}
		if got := runCommand(t, start("debug"), ""); got.status != 0 || !strings.Contains(got.stdout, "| "+want+"\n") {
			t.Errorf("pallium does not use the directory %s: %+v", want, got)
		}
		f := startProcess(t, start("exec", profile, "sh", "-c", "echo ready; exec sleep 1121"), nil)
		t.Cleanup(f.end)
		f.waitForText("ready\n")
		sessions, err := filepath.Glob(want + "/profile_*/session_0")
		if err != nil || len(sessions) != 1 {
			t.Errorf("the directory %s contains the sessions %q (%v), want one", want, sessions, err)
		}
		f.end()
	}

	t.Run("location", func(t *testing.T) {
		own := t.TempDir()
		if err := os.Chmod(own, 0o700); err != nil {
			t.Fatal(err)
		}
		if privileged() {
			for _, variable := range []string{"XDG_RUNTIME_DIR=" + own, "XDG_RUNTIME_DIR="} {
				expectDirectory(t, "/run/pallium", func(cmd *exec.Cmd) { cmd.Env = append(cmd.Env, variable) })
			}
			return
		}
		ofUser := filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "pallium")
		for variable, want := range map[string]string{
			own: filepath.Join(own, "pallium"), "": ofUser, "relative": ofUser, "/nonexistent": ofUser,
			"/run": ofUser, // It belongs to somebody else.
		} {
			expectDirectory(t, want, func(cmd *exec.Cmd) { cmd.Env = append(cmd.Env, "XDG_RUNTIME_DIR="+variable) })
		}
	})

	t.Run("not_logged_in", func(t *testing.T) {
		if !privileged() {
			t.Skip("only root can use the account of another user")
		}
		// Only for users who are logged in, the system creates a directory. It exists in memory, and so does the one that replaces it.
		const id = 1 // The user is called daemon.
		directory := fmt.Sprint("/dev/shm/pallium-", id)
		expectMissing(t, directory)
		expectMissing(t, fmt.Sprint("/run/user/", id))
		t.Cleanup(func() { os.RemoveAll(directory) })
		expectDirectory(t, directory, func(cmd *exec.Cmd) {
			cmd.Dir, cmd.Env = "/", []string{"HOME=/nonexistent", "PATH=" + os.Getenv("PATH")}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: id, Gid: id}}
		})
		if info, err := os.Stat(directory); err != nil || info.Mode() != fs.ModeDir|0o700 || info.Sys().(*syscall.Stat_t).Uid != id {
			t.Errorf("other users have access to the directory: %+v (%v)", info, err)
		}
	})

	t.Run("files", func(t *testing.T) {
		path := addProfile(t, "files", profile)
		startWaiting(t, "files")
		startWaiting(t, "--new-session", path)
		session := stateOf(t, path, 0)
		directory := filepath.Dir(session.directory)
		got := make(map[string]string)
		if err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			name, _ := filepath.Rel(directory, path)
			if got[name] = info.Mode().String(); strings.HasSuffix(name, "/netns/etc") { // These files are for the programs.
				return fs.SkipDir
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// Other users only have access to what the programs of another user in the session need.
		want := map[string]string{".": "drwx--x--x"}
		for index := range 2 {
			for name, mode := range map[string]string{
				"": "drwx--x--x", "lock": "-rw-------", "pid": "-rw-------", "state": "-rw-------", "control": "Srw-------",
				"netns": "drwx--x--x", "netns/etc": "drwxr-xr-x",
			} {
				want[filepath.Join(fmt.Sprint("session_", index), name)] = mode
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("got the files %v, want %v", got, want)
		}
		if info, err := os.Stat(filepath.Join(runtimeDir(t), "sessions.lock")); err != nil || info.Mode() != 0o600 {
			t.Errorf("got the file %+v (%v) for the lock of all sessions", info, err)
		}
		checkFile(t, filepath.Join(session.directory, "pid"), strconv.Itoa(session.PID))

		// The name of the directory is derived from a hash of the path, which can be longer than a name.
		if name := filepath.Base(directory); !regexp.MustCompile("^profile_pm[A-Za-z0-9_-]{43}$").MatchString(name) {
			t.Errorf("got the name %s", name)
		}
		other := filepath.Join(t.TempDir(), strings.Repeat(strings.Repeat("long", 60)+"/", 4), "profile")
		writeFile(t, other, profile)
		startWaiting(t, other)
		if name := filepath.Dir(stateOf(t, other, 0).directory); name == directory || len(name) != len(directory) {
			t.Errorf("got the directory %s for another profile, and %s for the first one", name, directory)
		}
	})
}

// TestMistakes checks that a mistake in a profile is an error that says what is wrong, and that nothing has happened before.
func TestMistakes(t *testing.T) {
	const (
		hopTypes  = "dummy, http, openvpn, ppp, script, socks, ssh, tor, wireguard"
		pathRules = "bind, blacklist, fsmount, mode, whitelist"
	)
	check := newSessionCheck(t)
	path := addProfile(t, "mistake", "{}")
	for profile, want := range map[string]string{
		"{": "invalid JSON in line 1, column 2: unexpected EOF",
		// the network
		`{"chain": [], "network": {}}`:          `chain: cannot be combined with the property "network"; use network.chain instead`,
		`{"bridge": {}}`:                        `bridge: this property must be inside the object "network", as network.bridge`,
		`{"sandbx": {"gvisor": true}}`:          "sandbx: unknown property (supported: chain, network, run, sandbox)",
		`{"network": 1}`:                        "network: must be an object, not a number",
		`{"network": {"chain": 1}}`:             "network.chain: must be an array, not a number",
		`{"network": {"kill_switch": "false"}}`: "network.kill_switch: must be true or false, not a string",
		`{"network": {"port_forwarding": {"local": ["tcp://127.0.0.1:80"]}}}`: "network.port_forwarding.local[0]: must have the format " +
			"<udp|tcp>://<host_ip>:<host_port>:<guest_ip>:<guest_port>",
		`{"chain": [{}]}`:                 `chain[0]: the property "type" is required (supported: ` + hopTypes + ")",
		`{"chain": [{"type": 1}]}`:        "chain[0].type: must be a string, not a number",
		`{"chain": [{"type": "gopher"}]}`: `chain[0].type: unknown hop type "gopher" (supported: ` + hopTypes + ")",
		`{"chain": [{"type": "slirp"}]}`:  `chain[0].type: unknown hop type "slirp" (supported: ` + hopTypes + ")",
		`{"chain": [{"type": "openconnect"}]}`: `chain[0].type: "openconnect" is not a hop type; use the type "script" with ` +
			"extra/scripts/openconnect from the source code of pallium",
		`{"chain": [{"type": "dummy"}, {"type": "socks"}]}`:      `chain[1]: the property "address" is required`,
		`{"chain": [{"type": "dummy", "providing_routes": []}]}`: "chain[0].providing_routes: unknown property (supported: dns, quiet, type)",
		`{"chain": [{"type": "socks", "address": "host"}]}`: `chain[0].address: the server must have the format <ip>[:<port>]: "host" ` +
			"is not an IP address",
		`{"chain": [{"type": "socks", "address": "192.0.2.1", "version": 6}]}`: "chain[0].version: must be 4 or 5",
		// the sandbox
		`{"sandbox": {"virtuser": 1}}`:                  "sandbox.virtuser: must be a string or an object, not a number",
		`{"sandbox": {"virtuser": {}}}`:                 `sandbox.virtuser: the property "name" is required`,
		`{"sandbox": {"gui": "wayland"}}`:               `sandbox.gui: must be true, false, "xpra" or "expose"`,
		`{"sandbox": {"paths": {"mode": "other"}}}`:     `sandbox.paths.mode: must be "append" or "base"`,
		`{"sandbox": {"paths": {"graylist": ["/a"]}}}`:  "sandbox.paths.graylist: unknown property (supported: " + pathRules + ")",
		`{"sandbox": {"paths": {"bind": [["/a"]]}}}`:    "sandbox.paths.bind[0]: must have the format [<path in the sandbox>, <path on the host>]",
		`{"sandbox": {"paths": {"fsmount": ["/a"]}}}`:   "sandbox.paths.fsmount[0]: must be an array in the format [<path in the sandbox>, <type of the file system>], not a string",
		`{"sandbox": {"files": {}, "paths": {}}}`:       `sandbox.files: cannot be combined with the property "paths", which has the same meaning`,
		`{"sandbox": {"virtuser": "mistake", "gui":2}}`: `sandbox.gui: must be true, false, "xpra" or "expose", not a number`,
		// the command
		`{"run": {"command": 1}}`:   "run.command: must be a string or an array of strings, not a number",
		`{"run": {"command": []}}`:  "run.command: must contain a program",
		`{"run": {"command": [1]}}`: "run.command[0]: must be a string, not a number",
	} {
		pallium(t, "exec", profile, "true").expect(t, 1, "", "Error: invalid profile: "+want+"\n")
		writeFile(t, path, profile)
		pallium(t, "run", "mistake").expect(t, 1, "", "Error: invalid profile "+path+": "+want+"\n")
	}

	// In YAML format, some mistakes are easier to make. No message contains a password.
	path = addProfile(t, "mistake.yml", "") // The other file has no effect any more.
	for profile, want := range map[string]string{
		"": "the document is empty",
		"chain:\n- type: socks\n  address: 192.0.2.1\n  username: jane\n  password: *secret\n": "invalid YAML in line 5, column 13: there is no " +
			`anchor with this name; a string that starts with "*" needs quotes`,
		"chain:\n- type: socks\n  address: 192.0.2.1\n  username: jane\n  password: 1234\n": "chain[0].password: must be a string, not a number",
		"chain:\n- type: socks\n  address: 192.0.2.1\n  username: jane\n  password: #secret\n": "invalid YAML in line 5, column 12: the value is " +
			"missing; a string that starts with one of #&!|> needs quotes, and an object without properties is {}",
		"network:\n\tchain: []\n": "invalid YAML in line 2, column 1: found character that cannot start any token; a string that starts with it " +
			"needs quotes, and tabs cannot indent a line",
		"run: {quiet: yes}\n":            "run.quiet: must be true or false, not a string",
		"sandbx:\n  gvisor: true\n":      "sandbx: unknown property (supported: chain, network, run, sandbox)",
		"chain: []\nchain: []\n":         `invalid YAML in line 2, column 1: the property "chain" appears more than once`,
		"run:\n  command: id\n---\nrun:": "invalid YAML in line 3, column 1: there must be only one document",
	} {
		runCommand(t, palliumCommand("exec", "-", "true"), profile).expect(t, 1, "", "Error: invalid profile: "+want+"\n")
		writeFile(t, path, profile)
		pallium(t, "run", "mistake").expect(t, 1, "", "Error: invalid profile "+path+": "+want+"\n")
	}
	// The virtual user of one of the profiles does not exist.
	expectMissing(t, filepath.Join(palliumDirs(t).VirtualUsers(), "mistake"))
	check.nothingRemains()
}

// TestOptions covers all notations of options.
func TestOptions(t *testing.T) {
	addProfile(t, "options", `{"run": {"command": "echo ready; exec sleep 1122"}}`)
	startWaiting(t, "options")
	startWaiting(t, "--new", "options") // the abbreviation of --new-session
	namespaces := make([]string, 2)
	for index := range namespaces {
		namespaces[index] = pallium(t, "exec", "--session", strconv.Itoa(index), "options", "sh", "-c", namespaceScript).stdout
	}
	if !strings.HasPrefix(namespaces[0], "net:[") || namespaces[0] == namespaces[1] {
		t.Fatalf("got the network namespaces %q, want different ones", namespaces)
	}

	t.Run("exec", func(t *testing.T) {
		for options, session := range map[string]int{
			"": 0, "--session=0": 0, "--session 1": 1, "--session=1": 1, "-s1": 1, "-s 1": 1, "-s=1": 1, "--sess 1": 1, "--quiet --session=1": 1,
			"-rs1": 1, "-rs 1": 1, "-r -s1": 1, "-s0 -s1": 1, "--quiet": 0, "--name=0 --q": 0,
		} {
			args := slices.Concat([]string{"exec"}, strings.Fields(options), []string{"options", "sh", "-c", namespaceScript + "; id -u"})
			want := os.Getuid()
			if strings.Contains(options, "-r") {
				want = 0
			}
			pallium(t, args...).expect(t, 0, fmt.Sprintf("%s%d\n", namespaces[session], want), "")
		}
		// Everything after the profile belongs to the command, except for one double dash.
		for arguments, want := range map[string]string{
			"echo -s1 --quiet -h": "-s1 --quiet -h\n", "-- echo --session=1": "--session=1\n", "echo -- a": "-- a\n", "-- echo -- a": "-- a\n",
		} {
			pallium(t, append([]string{"exec", "options"}, strings.Fields(arguments)...)...).expect(t, 0, want, "")
		}
		for _, args := range []string{"options", "options --", "--one-shot options", "-s1 {}"} {
			pallium(t, append([]string{"exec"}, strings.Fields(args)...)...).expect(t, 1, "", "Command required.\n")
		}
	})

	t.Run("shell", func(t *testing.T) {
		for args, session := range map[string]int{
			"options": 0, "options -s1": 1, "-s1 options": 1, "options --session=1 --quiet": 1, "--quiet options --sess 1": 1, "options -rs1": 1,
		} {
			cmd := palliumCommand(append([]string{"shell"}, strings.Fields(args)...)...)
			cmd.Env = append(os.Environ(), "SHELL=/bin/sh")
			runCommand(t, cmd, namespaceScript+"\n").expect(t, 0, namespaces[session], "")
		}
	})

	t.Run("mistakes", func(t *testing.T) {
		for args, want := range map[string]string{
			"exec -s x options true":    "argument -s/--session: invalid number: 'x'",
			"shell options --session":   "argument -s/--session: expected one argument",
			"run --quiet=1 options":     "argument --quiet: ignored explicit argument '1'",
			"stop options other":        "unrecognized arguments: other",
			"stop --unknown options":    "unrecognized arguments: --unknown",
			"run":                       "the following arguments are required: <config>",
			"cp --from options /source": "the following arguments are required: <dst>",
		} {
			got := pallium(t, strings.Fields(args)...)
			command, _, _ := strings.Cut(args, " ")
			if got.status != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "usage: pallium "+command+" ") ||
				!strings.HasSuffix(got.stderr, "\npallium "+command+": error: "+want+"\n") {
				t.Errorf("%q: got %+v, want the message %q", args, got, want)
			}
		}
	})

	t.Run("stop", func(t *testing.T) {
		pallium(t, "stop", "options", "-s1").expect(t, 0, "", "")
		expectSessions(t, "options", "0")
		pallium(t, "stop", "options").expect(t, 0, "", "")
		expectSessions(t, "options", "")
	})
}
