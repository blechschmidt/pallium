package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/terminal"
)

// The following tests use the program pallium like a user, as root and without root privileges.

// waitingProfile is a session that runs until it is stopped.
const waitingProfile = `{"run": {"command": ["sh", "-c", "echo ready; exec sleep 1100"]}}`

// palliumDirs returns the directories of the current user.
func palliumDirs(t *testing.T) config.Dirs {
	t.Helper()
	dirs, err := config.FindDirs()
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

// runtimeDir returns the directory with the state of all sessions of the current user.
func runtimeDir(t *testing.T) string {
	t.Helper()
	directory, err := palliumDirs(t).Runtime()
	if err != nil {
		t.Fatal(err)
	}
	return directory
}

// newSessionCheck starts a check for the sessions of the current user. The files of the locks remain after the first one.
func newSessionCheck(t *testing.T) *leakCheck {
	t.Helper()
	pallium(t, "exec", "{}", "true").expect(t, 0, "", "")
	return newLeakCheck(t, runtimeDir(t))
}

// addProfile creates a profile in the directory of the current user until the end of the test, and returns its path.
func addProfile(t *testing.T, name, content string) string {
	t.Helper()
	directory := palliumDirs(t).Profiles()
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, profileFile(name))
	writeFile(t, path, content)
	t.Cleanup(func() { os.Remove(path) })
	return path
}

// profileFile returns the name of the file for a profile. Its format is JSON, unless the name contains the extension of another one.
func profileFile(name string) string {
	if filepath.Ext(name) == "" {
		return name + ".json"
	}
	return name
}

// palliumCommand returns a command that runs pallium without its warnings, which depend on the system.
func palliumCommand(args ...string) *exec.Cmd {
	return exec.Command("pallium", append([]string{"--loglevel", "ERROR"}, args...)...)
}

// outcome is what the user sees.
type outcome struct {
	status         int // the exit status, or the negative number of the signal that has ended the process
	stdout, stderr string
}

// runCommand runs a command until its end.
func runCommand(t *testing.T, cmd *exec.Cmd, input string) outcome {
	t.Helper()
	if cmd.Stdin == nil {
		cmd.Stdin = strings.NewReader(input)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), waitTime)
	defer cancel()
	defer context.AfterFunc(ctx, func() {
		if ctx.Err() == context.DeadlineExceeded {
			cmd.Process.Kill()
		}
	})()
	cmd.Wait()
	if ctx.Err() != nil {
		t.Fatalf("%q does not end\n%s%s", cmd.Args, &stdout, &stderr)
	}
	return outcome{exitStatus(cmd.ProcessState.Sys().(syscall.WaitStatus)), stdout.String(), stderr.String()}
}

// pallium runs pallium without input until its end.
func pallium(t *testing.T, args ...string) outcome {
	t.Helper()
	return runCommand(t, palliumCommand(args...), "")
}

// expect compares everything with the expected outcome.
func (o outcome) expect(t *testing.T, status int, stdout, stderr string) {
	t.Helper()
	if want := (outcome{status, stdout, stderr}); o != want {
		t.Errorf("got the status %d, the output %q and the errors %q, want %d, %q and %q", o.status, o.stdout, o.stderr, status, stdout, stderr)
	}
}

// startPallium starts pallium in the background.
func startPallium(t *testing.T, args ...string) *frontEnd {
	t.Helper()
	return startProcess(t, palliumCommand(args...), nil)
}

// startWaiting runs a profile whose command writes "ready" and waits. The session ends at the end of the test.
func startWaiting(t *testing.T, args ...string) *frontEnd {
	t.Helper()
	f := startPallium(t, append([]string{"run"}, args...)...)
	t.Cleanup(f.end)
	f.waitForText("ready\n")
	return f
}

// end ends the front end, unless it has already ended, and waits until nothing is left of its session.
func (f *frontEnd) end() {
	f.t.Helper()
	if err := f.cmd.Process.Signal(syscall.SIGTERM); err != nil && err != os.ErrProcessDone {
		f.t.Error(err)
	}
	f.wait()
}

// expectSessions checks which sessions of a profile are running.
func expectSessions(t *testing.T, profile string, want string) {
	t.Helper()
	list := pallium(t, "list")
	if list.status != 0 || list.stderr != "" || !strings.HasPrefix(list.stdout, "PROFILE") {
		t.Errorf("got %+v", list)
	}
	for line := range strings.Lines(list.stdout) {
		if name, sessions, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "|"); strings.TrimSpace(name) == profile {
			if got := strings.TrimSpace(sessions); got != want {
				t.Errorf("the profile %s has the sessions %q, want %q", profile, got, want)
			}
			return
		}
	}
	t.Errorf("the list does not contain the profile %s:\n%s", profile, list.stdout)
}

// namespaceScript prints the network namespace of a program.
const namespaceScript = "readlink /proc/self/ns/net"

func ownNetwork(t *testing.T) string {
	t.Helper()
	namespace, err := namespaceOf(os.Getpid(), "net")
	if err != nil {
		t.Fatal(err)
	}
	return namespace
}

// checkPIDFile checks that a file contains the process ID of the init process whose namespace a program has printed.
func checkPIDFile(t *testing.T, path, namespace string) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSuffix(string(content), "\n"))
	if err != nil {
		t.Fatalf("the PID file contains %q", content)
	}
	if got, err := namespaceOf(pid, "net"); err != nil || got != strings.TrimSpace(namespace) {
		t.Errorf("the process %d uses the network namespace %s (%v), want %s", pid, got, err, namespace)
	}
}

// checkQuiet checks that the option --quiet and the property run.quiet hide the messages about the session, but not the
// output of the program. The arguments are those in front of the profile and after it.
func checkQuiet(t *testing.T, before []string, after ...string) {
	t.Helper()
	program := addProgram(t, "echo output; echo error >&2")
	addProfile(t, "loud", fmt.Sprintf(`{"run": {"command": [%q]}}`, program))
	addProfile(t, "quiet", fmt.Sprintf(`{"run": {"command": [%q], "quiet": true}}`, program))
	for _, test := range []struct {
		options []string
		profile string
		loud    bool
	}{{nil, "loud", true}, {[]string{"--quiet"}, "loud", false}, {nil, "quiet", false}} {
		args := slices.Concat([]string{"--loglevel", "DEBUG"}, before, test.options, []string{test.profile}, after)
		cmd := exec.Command("pallium", args...)
		cmd.Env = append(os.Environ(), "SHELL="+program, "PATH="+filepath.Dir(program)+":"+os.Getenv("PATH"))
		got := runCommand(t, cmd, "")
		if loud := strings.Contains(got.stderr, "the session is ready"); loud != test.loud {
			t.Errorf("%q: messages about the session: %t, want %t", args, loud, test.loud)
		}
		if got.status != 0 || got.stdout != "output\n" || !strings.Contains(got.stderr, "error\n") {
			t.Errorf("%q: got %+v", args, got)
		}
	}
}

// testProgram is the name of all programs that addProgram creates.
const testProgram = "test-program"

// addProgram creates a shell script that is a program, and returns its path.
func addProgram(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), testProgram)
	writeProgram(t, path, script)
	return path
}

// writeProgram creates a shell script that everybody can run.
func writeProgram(t *testing.T, path, script string) {
	t.Helper()
	writeFile(t, path, "#!/bin/sh\n"+script+"\n")
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestRun(t *testing.T) {
	t.Run("command", func(t *testing.T) {
		path := addProfile(t, "command", `{"run": {"command": ["sh", "-c", "id -u; hostname; readlink /proc/self/ns/net; echo \"$0,$1\"; pwd >&2", "a b", ""]}}`)
		t.Chdir(t.TempDir())
		directory, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		for _, profile := range []string{"command", path} {
			got := pallium(t, "run", profile)
			lines := strings.Split(got.stdout, "\n")
			if len(lines) != 5 || lines[0]+"\n" != fmt.Sprintln(os.Getuid()) || lines[1] != "pallium" || lines[2] == ownNetwork(t) || lines[3] != "a b," ||
				got.stderr != directory+"\n" || got.status != 0 {
				t.Errorf("got %+v", got)
			}
		}
	})

	t.Run("default command", func(t *testing.T) {
		addProfile(t, "default", "{}")
		cmd := palliumCommand("run", "default")
		cmd.Env = append(os.Environ(), "SHELL=/bin/sh")
		runCommand(t, cmd, "echo shell-$((1 + 1)); exit 3\n").expect(t, 3, "shell-2\n", "")
	})

	t.Run("shell_command", func(t *testing.T) {
		addProfile(t, "shell-command", `{"run": {"command": "echo $((1 + 1)) | sed 's/$/!/'; echo \"$0\""}}`)
		pallium(t, "run", "shell-command").expect(t, 0, "2!\n/bin/sh\n", "")
	})

	t.Run("quiet", func(t *testing.T) { checkQuiet(t, []string{"run"}) })

	t.Run("pid_file", func(t *testing.T) {
		addProfile(t, "pid", `{"run": {"command": "cat \"$PID_FILE\"; readlink /proc/self/ns/net; sleep 1101"}}`)
		path := filepath.Join(t.TempDir(), "pid")
		f := startProcess(t, palliumCommand("run", "--pid-file", path, "pid"), func(cmd *exec.Cmd) { cmd.Env = append(os.Environ(), "PID_FILE="+path) })
		f.waitForText("net:[")
		pid, namespace, _ := strings.Cut(f.text(), "\n") // The file exists before the command starts.
		if _, err := strconv.Atoi(pid); err != nil {
			t.Errorf("the command has read %q from the file", pid)
		}
		checkPIDFile(t, path, namespace)

		// An error ends the session.
		if got := pallium(t, "run", "--new-session", "--pid-file", "/nonexistent/pid", "pid"); got.status != 1 || got.stdout != "" ||
			got.stderr != "Error: cannot write the PID file: open /nonexistent/pid: no such file or directory\n" {
			t.Errorf("got %+v", got)
		}
		expectSessions(t, "pid", "0")
	})

	t.Run("terminal", func(t *testing.T) {
		addProfile(t, "terminal", `{"run": {"command": "test -t 0 && test -t 1 && test -t 2 && stty size; echo waiting; exec sleep 1102"}}`)
		u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
		mode := u.mode()
		f := startProcess(t, palliumCommand("run", "terminal"), u.use)
		u.expect("31 99\r\nwaiting")
		u.enter("\x03")
		u.expect("Interrupted.")
		if status := f.wait(); status != 130 {
			t.Errorf("got the status %d after Ctrl+C", status)
		}
		if after := u.mode(); after != mode {
			t.Errorf("the mode of the terminal has changed from %+v to %+v", mode, after)
		}
	})

	t.Run("pipe", func(t *testing.T) {
		addProfile(t, "pipe", `{"run": {"command": ["sh", "-c", "! test -t 0 && cat"]}}`)
		input := strings.Repeat("\x00\x01\x03\x04\r\n\xff", 50000)
		runCommand(t, palliumCommand("run", "pipe"), input).expect(t, 0, input, "")
	})

	t.Run("exit_status", func(t *testing.T) {
		for command, want := range map[string]outcome{
			`"exit 0"`:             {},
			`"exit 7"`:             {status: 7},
			`"kill -TERM $$"`:      {status: 143},
			`"kill -INT $$"`:       {status: 130, stderr: "Interrupted.\n"},
			`["/nonexistent", ""]`: {status: 1, stderr: "Error: cannot start /nonexistent: stat /nonexistent: no such file or directory\n"},
			`["nonexistent"]`:      {status: 1, stderr: "Error: cannot start nonexistent: search in PATH: no such file or directory\n"},
		} {
			addProfile(t, "status", `{"run": {"command": `+command+`}}`)
			if got := pallium(t, "run", "status"); got != want {
				t.Errorf("%s: got %+v, want %+v", command, got, want)
			}
		}
	})

	t.Run("interrupt", func(t *testing.T) {
		addProfile(t, "waiting", waitingProfile)
		for signal, want := range map[syscall.Signal]string{syscall.SIGINT: "ready\nInterrupted.\n", syscall.SIGTERM: "ready\n", syscall.SIGHUP: "ready\n"} {
			f := startWaiting(t, "waiting")
			f.signal(signal)
			if status := f.wait(); status != 128+int(signal) || f.text() != want {
				t.Errorf("%v: got the status %d and the output %q, want %d and %q", signal, status, f.text(), 128+int(signal), want)
			}
			expectSessions(t, "waiting", "")
		}
	})

	t.Run("session_lifetime", func(t *testing.T) {
		// The session ends together with its command, even if other programs are still running.
		addProfile(t, "lifetime", `{"run": {"command": ["sh", "-c", "sleep 1103 & echo ready; read line"]}}`)
		check := newSessionCheck(t)
		input, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		defer write.Close()
		f := startProcess(t, palliumCommand("run", "lifetime"), func(cmd *exec.Cmd) { cmd.Stdin = input })
		f.waitForText("ready")
		expectSessions(t, "lifetime", "0")
		pallium(t, "exec", "lifetime", "pgrep", "--count", "--exact", "sleep").expect(t, 0, "1\n", "")
		fmt.Fprintln(write)
		if status := f.wait(); status != 0 {
			t.Errorf("got the status %d", status)
		}
		check.nothingRemains()
		expectSessions(t, "lifetime", "")
	})
}

func TestSessions(t *testing.T) {
	path := addProfile(t, "sessions", waitingProfile)
	const refused = "Error: the profile is already running (--new-session creates another session)\n"

	t.Run("already_running", func(t *testing.T) {
		first := startWaiting(t, "sessions")
		pallium(t, "run", "sessions").expect(t, 1, "", refused)
		pallium(t, "run", path).expect(t, 1, "", refused)
		expectSessions(t, "sessions", "0")
		first.end()
		startWaiting(t, "sessions")
		expectSessions(t, "sessions", "0")
	})

	t.Run("new_session", func(t *testing.T) {
		startWaiting(t, "--new-session", "sessions")
		startWaiting(t, "--new-session", path)
		expectSessions(t, "sessions", "0, 1")
	})

	t.Run("indexes", func(t *testing.T) {
		var sessions []*frontEnd
		namespaces := make(map[string]bool)
		for index := range 3 {
			sessions = append(sessions, startWaiting(t, "--new-session", "sessions"))
			got := pallium(t, "exec", "--session", strconv.Itoa(index), "sessions", "sh", "-c", namespaceScript)
			if got.status != 0 || got.stderr != "" || namespaces[got.stdout] {
				t.Errorf("session %d: got %+v", index, got)
			}
			namespaces[got.stdout] = true
			if first := pallium(t, "exec", "sessions", "sh", "-c", namespaceScript); index == 0 && first != got {
				t.Errorf("the first session is not the default: got %+v, want %+v", first, got)
			}
		}
		expectSessions(t, "sessions", "0, 1, 2")
		// The index of a session does not change, and one that is not in use any more is assigned again.
		sessions[1].end()
		expectSessions(t, "sessions", "0, 2")
		startWaiting(t, "--new-session", "sessions")
		expectSessions(t, "sessions", "0, 1, 2")
	})

	t.Run("at_the_same_time", func(t *testing.T) {
		for _, test := range []struct {
			args     []string
			sessions string
			texts    []string
		}{
			{[]string{"run", "--new-session", "sessions"}, "0, 1, 2, 3", []string{"ready\n", "ready\n", "ready\n", "ready\n"}},
			{[]string{"run", "sessions"}, "0", []string{refused, refused, refused, "ready\n"}},
		} {
			var sessions []*frontEnd
			for range test.texts {
				sessions = append(sessions, startPallium(t, test.args...))
				t.Cleanup(sessions[len(sessions)-1].end)
			}
			eventually(t, func() error {
				var texts []string
				for _, session := range sessions {
					texts = append(texts, session.text())
				}
				if slices.Sort(texts); !slices.Equal(texts, test.texts) {
					return fmt.Errorf("got the outputs %q, want %q", texts, test.texts)
				}
				return nil
			})
			expectSessions(t, "sessions", test.sessions)
			for _, session := range sessions {
				session.end()
			}
		}
	})

	t.Run("unknown_index", func(t *testing.T) {
		startWaiting(t, "sessions")
		for _, args := range [][]string{
			{"exec", "-s", "1", "sessions", "true"}, {"shell", "-s1", "sessions"}, {"stop", "-s", "1", "sessions"},
			{"cp", "-s", "1", "--from", "sessions", "/etc/hosts", "."}, {"mv", "-s", "1", "--to", "sessions", "/nonexistent", "/tmp"},
		} {
			if got := pallium(t, args...); got.status != 1 || got.stdout != "" ||
				!strings.HasPrefix(got.stderr, "Error: ") || !strings.HasSuffix(got.stderr, "there is no running session with the index 1\n") {
				t.Errorf("%q: got %+v", args, got)
			}
		}
		pallium(t, "exec", "-s", "-1", "sessions", "true").expect(t, 1, "", "Error: there is no running session with the index -1\n")
		for _, namespace := range []string{"1", "-2"} {
			pallium(t, "exec", "--namespace", namespace, "sessions", "true").expect(t, 1, "", "Error: cannot join the session: there is no network "+
				"namespace with the index "+namespace+": the session has those from 0 to 0, and negative indexes count from the end\n")
		}
	})

	t.Run("converted_profile", func(t *testing.T) {
		// A session belongs to the name of the profile. All commands therefore find it although the file has another format now.
		path := addProfile(t, "converted", waitingProfile)
		first := startWaiting(t, "converted")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		converted := addProfile(t, "converted.yml", "sandbox: {hostname: converted}\nrun: {command: echo ready; exec sleep 1124}\n")
		pallium(t, "run", "converted").expect(t, 1, "", refused)
		pallium(t, "run", converted).expect(t, 1, "", refused)
		second := startWaiting(t, "--new-session", "converted")
		expectSessions(t, "converted", "0, 1")
		for _, profile := range []string{"converted", converted, path} {
			pallium(t, "exec", profile, "hostname").expect(t, 0, "pallium\n", "")
			pallium(t, "exec", "-s1", profile, "hostname").expect(t, 0, "converted\n", "")
		}
		target := filepath.Join(t.TempDir(), "hosts")
		pallium(t, "cp", "--from", "converted", "/etc/hosts", target).expect(t, 0, "", "")
		checkFile(t, target, readFile(t, "/etc/hosts"))

		// Scripts of the user still get to know which file each session has used.
		supervisors := []int{stateOf(t, path, 0).PID, stateOf(t, converted, 1).PID}
		report := pallium(t, "debug").stdout
		for index, supervisor := range supervisors {
			if want := fmt.Sprintf("| converted, index %d, supervisor %d\n", index, supervisor); !strings.Contains(report, want) {
				t.Errorf("the report does not contain %q:\n%s", want, report)
			}
		}
		pallium(t, "stop", "converted").expect(t, 0, "", "")
		expectSessions(t, "converted", "1")
		if err := os.Remove(converted); err != nil {
			t.Fatal(err)
		}
		pallium(t, "stop", "-s1", "converted").expect(t, 0, "", "")
		for _, f := range []*frontEnd{first, second} {
			if status := f.wait(); status != 130 {
				t.Errorf("the front end has ended with the status %d", status)
			}
		}
		pallium(t, "stop", "converted").expect(t, 1, "", "Error: cannot find the profile: there is no file converted.yml, converted.yaml or "+
			"converted.json in "+filepath.Dir(path)+"\n")
	})

	t.Run("changed_profile", func(t *testing.T) {
		// Commands that use a running session only need the path of the profile.
		path := addProfile(t, "changed", waitingProfile)
		f := startWaiting(t, "changed")
		writeFile(t, path, "{")
		expectSessions(t, "changed", "0")
		pallium(t, "exec", "changed", "echo", "a").expect(t, 0, "a\n", "")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		pallium(t, "exec", "changed", "echo", "b").expect(t, 0, "b\n", "")
		pallium(t, "stop", "changed").expect(t, 0, "", "")
		f.wait()
	})

	t.Run("killed", func(t *testing.T) {
		// The files of a session remain if its supervisor is killed, but nobody takes them for a running session.
		f := startWaiting(t, "sessions")
		kill(t, stateOf(t, path, 0).PID, syscall.SIGKILL)
		if status := f.wait(); status != 1 {
			t.Errorf("got the status %d after the end of the supervisor", status)
		}
		expectSessions(t, "sessions", "")
		pallium(t, "exec", "sessions", "true").expect(t, 1, "", "Error: there is no running session with the index 0\n")
		startWaiting(t, "sessions").end()
		if entries, err := filepath.Glob(filepath.Join(runtimeDir(t), "profile_*")); err != nil || len(entries) > 0 {
			t.Errorf("these files remain: %v (%v)", entries, err)
		}
	})
}

// sessionState is the state that a session stores for scripts of the user.
type sessionState struct {
	PID   int `json:"pid"`
	Chain []struct {
		Netns struct {
			PID int    `json:"pid"`
			FD  string `json:"fd"`
			Etc string `json:"etc"`
		} `json:"netns"`
	} `json:"chain"`

	directory string // the one with the files of the session
}

// stateOf returns the state of a session of the current user. The profile is the path of a file.
func stateOf(t *testing.T, profile string, index int) sessionState {
	t.Helper()
	return stateIn(t, runtimeDir(t), profile, index)
}

// stateIn returns the state of a session of the user with the given runtime directory.
func stateIn(t *testing.T, directory, profile string, index int) sessionState {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(directory, "profile_*", fmt.Sprint("session_", index), "state"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var state struct {
			sessionState
			Profile string `json:"profile"`
		}
		if err := json.Unmarshal(content, &state); err != nil {
			t.Fatal(err)
		}
		if state.Profile == "file://"+profile {
			state.directory = filepath.Dir(path)
			return state.sessionState
		}
	}
	t.Fatalf("the profile %s has no session %d", profile, index)
	return sessionState{}
}

func TestShell(t *testing.T) {
	addProfile(t, "shell", waitingProfile)
	program := addProgram(t, "echo \"my shell $#\"; id -u; "+namespaceScript+"; exit 5")
	startWaiting(t, "shell")
	startWaiting(t, "--new-session", "shell")
	namespace := func(args ...string) string {
		t.Helper()
		return pallium(t, slices.Concat([]string{"exec"}, args, []string{"shell", "sh", "-c", namespaceScript})...).stdout
	}
	open := func(args ...string) outcome {
		t.Helper()
		cmd := palliumCommand(append([]string{"shell"}, args...)...)
		cmd.Env = append(os.Environ(), "SHELL="+program)
		return runCommand(t, cmd, "")
	}
	user := fmt.Sprintln(os.Getuid())

	t.Run("running_session", func(t *testing.T) {
		open("shell").expect(t, 5, "my shell 0\n"+user+namespace(), "")
		// Without the variable, it is sh.
		cmd := palliumCommand("shell", "shell")
		cmd.Env = slices.DeleteFunc(os.Environ(), func(variable string) bool { return strings.HasPrefix(variable, "SHELL=") })
		runCommand(t, cmd, "echo \"$0\"; exit 6").expect(t, 6, "sh\n", "")
	})
	t.Run("session", func(t *testing.T) {
		for _, options := range [][]string{{"-s", "1"}, {"-s1"}, {"--session", "1"}} {
			open(append(options, "shell")...).expect(t, 5, "my shell 0\n"+user+namespace("-s", "1"), "")
		}
	})
	t.Run("root", func(t *testing.T) {
		for _, option := range []string{"-r", "--root"} {
			open(option, "shell").expect(t, 5, "my shell 0\n0\n"+namespace(), "")
		}
	})
	t.Run("one_shot", func(t *testing.T) {
		got := open("--one-shot", "shell")
		shown, isNew := strings.CutPrefix(got.stdout, "my shell 0\n"+user)
		if got.status != 5 || got.stderr != "" || !isNew || !strings.HasPrefix(shown, "net:[") ||
			slices.Contains([]string{namespace(), namespace("-s1"), ownNetwork(t) + "\n"}, shown) {
			t.Errorf("got %+v", got)
		}
		expectSessions(t, "shell", "0, 1")
	})
	t.Run("namespace", func(t *testing.T) {
		path := addProfile(t, "two-hops", twoHops)
		startWaiting(t, "two-hops")
		state := stateOf(t, path, 0)
		for index, hop := range map[string]int{"0": 0, "1": 1, "-1": 1, "-2": 0} {
			want := networkOf(t, state.PID, state.Chain[hop].Netns.PID)
			open("--namespace", index, "two-hops").expect(t, 5, "my shell 0\n"+user+want+"\n", "")
		}
	})
	t.Run("quiet", func(t *testing.T) { checkQuiet(t, []string{"shell", "--one-shot"}) })
	t.Run("pid_file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pid")
		open("--pid-file", path, "-s", "1", "shell").expect(t, 5, "my shell 0\n"+user+namespace("-s1"), "")
		checkPIDFile(t, path, namespace("-s1"))
	})
	t.Run("terminal", func(t *testing.T) {
		u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
		cmd := palliumCommand("shell", "shell")
		cmd.Env = append(os.Environ(), "SHELL=/bin/sh")
		f := startProcess(t, cmd, u.use)
		u.enter("echo \"size $(stty size)\"\r")
		u.expect("size 31 99")
		// The program writes the text itself, because Ctrl+C has no effect while the shell is starting it.
		u.enter("sh -c 'echo waiting-$((1 + 1)); exec sleep 1104'\r")
		u.expect("waiting-2")
		u.enter("\x03") // Only the program ends, but not the shell.
		u.enter("echo next-$((1 + 1)); exit 4\r")
		u.expect("next-2")
		if status := f.wait(); status != 4 {
			t.Errorf("got the status %d", status)
		}
	})
}

// twoHops is a session with two network namespaces.
const twoHops = `{"network": {"chain": [{"type": "dummy"}, {"type": "dummy"}]}, "run": {"command": ["sh", "-c", "echo ready; exec sleep 1105"]}}`

func TestExec(t *testing.T) {
	path := addProfile(t, "exec", `{"run": {"command": "echo ready; exec sleep 1106"}}`)
	startWaiting(t, "exec")
	startWaiting(t, "--new-session", "exec")
	namespace := func(args ...string) string {
		t.Helper()
		got := pallium(t, slices.Concat([]string{"exec"}, args, []string{"exec", "sh", "-c", namespaceScript})...)
		if got.status != 0 || got.stderr != "" {
			t.Errorf("%q: got %+v", args, got)
		}
		return got.stdout
	}

	t.Run("command", func(t *testing.T) {
		pallium(t, "exec", "exec", "printf", "[%s]", "a b", "", "--quiet", "-r", "--", "*", "\xff").expect(t, 0, "[a b][][--quiet][-r][--][*][\xff]", "")
		pallium(t, "exec", path, "--", "echo", "--", "a").expect(t, 0, "-- a\n", "")
		// The program runs in the environment of the user, except for the network.
		t.Chdir(t.TempDir())
		directory, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		cmd := palliumCommand("exec", "exec", "sh", "-c", `echo "$VARIABLE"; pwd; umask; umask 0; echo changed > file; id -u; id -G`)
		cmd.Env = append(os.Environ(), "VARIABLE=a  b")
		groups := pallium(t, "exec", "exec", "id", "-G").stdout
		umask := runCommand(t, exec.Command("sh", "-c", "umask"), "").stdout
		runCommand(t, cmd, "").expect(t, 0, "a  b\n"+directory+"\n"+umask+fmt.Sprintln(os.Getuid())+groups, "")
		if content, err := os.ReadFile("file"); err != nil || string(content) != "changed\n" {
			t.Errorf("got the content %q (%v)", content, err)
		}
		if got := namespace(); got != fmt.Sprintln(networkOf(t, stateOf(t, path, 0).PID, stateOf(t, path, 0).Chain[0].Netns.PID)) {
			t.Errorf("the program has run in the network namespace %s", got)
		}
	})
	t.Run("one_shot", func(t *testing.T) {
		got := namespace("--one-shot", "--session", "7") // The index has no effect.
		if slices.Contains([]string{namespace(), namespace("-s1"), ownNetwork(t) + "\n"}, got) {
			t.Errorf("the command has run in %s, which is not a new session", got)
		}
		expectSessions(t, "exec", "0, 1")
	})
	t.Run("root", func(t *testing.T) {
		for _, option := range []string{"-r", "--root"} {
			pallium(t, "exec", option, "exec", "sh", "-c", "id -u; id -g; ip link set lo mtu 1400; ip link show lo | grep -o 'mtu 1400'").
				expect(t, 0, "0\n0\nmtu 1400\n", "")
		}
		if os.Getuid() != 0 {
			// Without the option, or outside of the session, there are no privileges.
			for _, args := range [][]string{{"exec", "exec", "ip", "link", "set", "lo", "mtu", "1300"}, {"exec", "-r", "exec", "cat", "/etc/shadow"}} {
				if got := pallium(t, args...); got.status == 0 || got.stdout != "" {
					t.Errorf("%q: got %+v", args, got)
				}
			}
		}
	})
	t.Run("privileges", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root keeps its privileges")
		}
		pallium(t, "exec", "exec", "sh", "-c", "grep -E 'Cap(Inh|Prm|Eff|Amb)' /proc/self/status | tr -s '\t' ' '").expect(t, 0,
			"CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapAmb: 0000000000000000\n", "")
		// The program has no power over the namespaces, not even with sudo, although the user may use that otherwise.
		for _, command := range []string{
			"mount -t tmpfs tmpfs /mnt", "umount /proc", "ip link set dev lo down", "hostname changed", "sudo --non-interactive true",
			"nsenter --target 1 --net true", "ls /proc/1/root/", "cat /proc/1/environ", "cat /etc/shadow",
		} {
			got := pallium(t, append([]string{"exec", "exec"}, strings.Fields(command)...)...)
			if got.status == 0 || got.status == 1 && strings.HasPrefix(got.stderr, "Error: ") || got.stdout != "" {
				t.Errorf("%s: got %+v", command, got)
			}
		}
	})
	t.Run("namespace", func(t *testing.T) {
		path := addProfile(t, "two-hops", twoHops)
		startWaiting(t, "two-hops")
		state := stateOf(t, path, 0)
		if len(state.Chain) != 2 {
			t.Fatalf("got the state %+v", state)
		}
		for index, hop := range map[string]int{"0": 0, "1": 1, "-1": 1, "-2": 0} {
			want := networkOf(t, state.PID, state.Chain[hop].Netns.PID)
			pallium(t, "exec", "--namespace", index, "two-hops", "sh", "-c", namespaceScript).expect(t, 0, want+"\n", "")
			if index == "-1" {
				pallium(t, "exec", "two-hops", "sh", "-c", namespaceScript).expect(t, 0, want+"\n", "")
			}
		}
	})
	t.Run("session", func(t *testing.T) {
		second := namespace("--session", "1")
		if second == namespace("--session", "0") || second != namespace("-s1") {
			t.Errorf("got the network namespace %s for the second session", second)
		}
	})
	t.Run("quiet", func(t *testing.T) { checkQuiet(t, []string{"exec", "--one-shot"}, testProgram) })
	t.Run("pid_file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pid")
		if got := namespace("-s1", "--pid-file", path); got != namespace("-s1") {
			t.Errorf("got the network namespace %s", got)
		}
		checkPIDFile(t, path, namespace("-s1"))
	})
	t.Run("exit_status", func(t *testing.T) {
		for script, status := range map[string]int{"exit 0": 0, "exit 9": 9, "exit 255": 255, "kill -KILL $$": 137} {
			pallium(t, "exec", "exec", "sh", "-c", script).expect(t, status, "", "")
			pallium(t, "exec", "--one-shot", "exec", "sh", "-c", script).expect(t, status, "", "")
		}
		pallium(t, "exec", "exec", "/nonexistent").expect(t, 1, "", "Error: cannot start /nonexistent: stat /nonexistent: no such file or directory\n")
	})
	t.Run("pipe", func(t *testing.T) {
		input := strings.Repeat("\x00\x01\x03\x04\r\n\xff", 50000)
		runCommand(t, palliumCommand("exec", "exec", "cat"), input).expect(t, 0, input, "")
	})
	t.Run("interrupt", func(t *testing.T) {
		f := startPallium(t, "exec", "exec", "sh", "-c", "echo ready; exec sleep 1107")
		f.waitForText("ready")
		f.signal(syscall.SIGINT)
		if status := f.wait(); status != 130 || f.text() != "ready\nInterrupted.\n" {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
		expectSessions(t, "exec", "0, 1")
	})
	t.Run("end_of_session", func(t *testing.T) {
		first := startWaiting(t, "--new-session", "exec")
		ended := map[int]*frontEnd{
			143: startPallium(t, "exec", "-s2", "exec", "sh", "-c", "echo ready; exec sleep 1109"),
			137: startPallium(t, "exec", "-s2", "exec", "sh", "-c", "trap '' TERM HUP; echo ready; while true; do sleep 1; done"),
		}
		for _, f := range ended {
			f.waitForText("ready")
		}
		first.end()
		for want, f := range ended {
			if status := f.wait(); status != want || f.text() != "ready\n" {
				t.Errorf("got the status %d and the output %q, want %d", status, f.text(), want)
			}
		}
	})

	t.Run("workdir", func(t *testing.T) {
		t.Chdir("/usr")
		for workdir, want := range map[string]string{"": "/usr", "/usr/bin": "/usr/bin", "share": "/usr/share"} {
			profile := fmt.Sprintf(`{"sandbox": {"workdir": %q}, "run": {"command": "pwd; echo ready; exec sleep 1110"}}`, workdir)
			pallium(t, "exec", profile, "pwd").expect(t, 0, want+"\n", "")
			addProfile(t, "workdir", profile)
			f := startWaiting(t, "workdir")
			if got := f.text(); got != want+"\nready\n" {
				t.Errorf("%q: got the output %q", workdir, got)
			}
			pallium(t, "exec", "workdir", "pwd").expect(t, 0, want+"\n", "")
			f.end()
		}
		got := pallium(t, "exec", `{"sandbox": {"workdir": "/nonexistent"}}`, "pwd")
		got.expect(t, 1, "", "Error: cannot change to the working directory /nonexistent: no such file or directory\n")

		if privileged() { // With sudo, a user can run pallium in a directory to which only another user has access.
			directory := t.TempDir()
			t.Chdir(directory)
			if err := os.Chmod(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			account := testerAccount(t)
			cmd := exec.Command("pallium", "--loglevel", "INFO", "exec", "{}", "pwd")
			cmd.Env = append(os.Environ(), "HOME="+account.HomeDir, "XDG_RUNTIME_DIR=/run/user/"+account.Uid)
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: lookupTester(t)}
			got := runCommand(t, cmd, "")
			if got.status != 0 || got.stdout != "/\n" || !strings.Contains(got.stderr, "directory="+strconv.Quote(directory)) {
				t.Errorf("got %+v", got)
			}
		}
	})

	t.Run("inline_json", func(t *testing.T) {
		pallium(t, "exec", ` {"sandbox": {"hostname": "inline"}}`, "hostname").expect(t, 0, "inline\n", "")
		// Each use creates a new session.
		first := startPallium(t, "exec", "{}", "sh", "-c", "echo ready; exec sleep 1108")
		first.waitForText("ready")
		pallium(t, "exec", "{}", "pgrep", "--count", "--exact", "sleep").expect(t, 1, "0\n", "")
		first.end()
		cmd := palliumCommand("shell", "{}")
		cmd.Env = append(os.Environ(), "SHELL=/bin/sh")
		runCommand(t, cmd, "hostname").expect(t, 0, "pallium\n", "")
	})
	t.Run("stdin_profile", func(t *testing.T) {
		// Nothing is left of the input for the program.
		for _, profile := range []string{"{\"sandbox\":\n{\"hostname\": \"piped\"}}\n", "# YAML\nsandbox:\n  hostname: piped\n"} {
			cmd := palliumCommand("exec", "-", "sh", "-c", "hostname; cat")
			runCommand(t, cmd, profile).expect(t, 0, "piped\n", "")
		}
		cmd := palliumCommand("shell", "-")
		cmd.Env = append(os.Environ(), "SHELL="+addProgram(t, "hostname; exit 3"))
		runCommand(t, cmd, "{}").expect(t, 3, "pallium\n", "")
		runCommand(t, palliumCommand("exec", "-", "true"), "").expect(t, 1, "", "Error: invalid profile: the document is empty\n")
	})
	t.Run("stdin_profile_interrupt", func(t *testing.T) {
		input, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		defer write.Close()
		f := startProcess(t, palliumCommand("exec", "-", "true"), func(cmd *exec.Cmd) { cmd.Stdin = input })
		fmt.Fprint(write, "{")
		f.whileRunning(func() error { // until pallium has read the first part
			if waiting, err := unix.IoctlGetInt(int(input.Fd()), unix.TIOCINQ); err != nil || waiting > 0 {
				return fmt.Errorf("%d bytes are waiting (%v)", waiting, err)
			}
			return nil
		})
		f.signal(syscall.SIGINT)
		if status := f.wait(); status != 130 || f.text() != "Interrupted.\n" {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
	})
	t.Run("stdin_profile_terminal", func(t *testing.T) {
		for name, script := range map[string]string{
			"all":         "test -t 0 && test -t 1 && test -t 2 && stty size && echo waiting && read line && echo got-$line",
			"stdout only": "test -t 0 && test -t 1 && ! test -t 2 && stty size && echo waiting && read line && echo got-$line",
			"stderr only": "test -t 0 && ! test -t 1 && test -t 2 && stty size >&2 && echo waiting >&2 && read line && echo got-$line >&2",
		} {
			t.Run(name, func(t *testing.T) {
				u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
				f := startProcess(t, palliumCommand("exec", "-", "sh", "-c", script), func(cmd *exec.Cmd) {
					cmd.Stdin = strings.NewReader("{}")
					cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 1}
					if name != "stderr only" {
						cmd.Stdout = u.terminal
					}
					if name != "stdout only" {
						cmd.Stderr = u.terminal
					}
					if name == "stderr only" {
						cmd.SysProcAttr.Ctty = 2
					}
				})
				u.expect("31 99\r\nwaiting")
				u.enter("input\r")
				u.expect("got-input")
				if status := f.wait(); status != 0 {
					t.Errorf("got the status %d", status)
				}
			})
		}
	})
}

// networkOf returns the network namespace of a process whose parent is the given one.
func networkOf(t *testing.T, parent, pid int) string {
	t.Helper()
	if got, err := parentOf(strconv.Itoa(pid)); err != nil || got != strconv.Itoa(parent) {
		t.Errorf("the parent of the process %d is %s (%v), want %d", pid, got, err, parent)
	}
	namespace, err := namespaceOf(pid, "net")
	if err != nil {
		t.Fatal(err)
	}
	return namespace
}

// TestInformation checks the commands that only show something.
func TestInformation(t *testing.T) {
	path := addProfile(t, "waiting", waitingProfile)
	addProfile(t, "broken", `{"chain": 1, "run": 2}`)
	addProfile(t, "socks", `{"chain": [{"type": "socks", "address": "192.0.2.1", "username": "jane", "password": "a secret"}]}`)
	misspelled := addProfile(t, "misspelled", `{"typo": 1}`)
	startWaiting(t, "waiting")
	startWaiting(t, "--new-session", "waiting")
	state := stateOf(t, path, 1)

	// expectLines checks that these lines are part of a table. The columns can be wider than here.
	expectLines := func(t *testing.T, got outcome, want ...string) {
		t.Helper()
		if got.status != 0 || got.stderr != "" {
			t.Errorf("got the status %d and the errors %q", got.status, got.stderr)
		}
		spaces := regexp.MustCompile(` +(\||\n)`)
		text := "\n" + spaces.ReplaceAllString(got.stdout, "$1")
		for _, line := range want {
			if !strings.Contains(text, "\n"+spaces.ReplaceAllString(line, "$1")+"\n") {
				t.Errorf("the output does not contain the line %q:\n%s", line, got.stdout)
			}
		}
	}

	t.Run("list", func(t *testing.T) {
		expectLines(t, pallium(t, "list"), "PROFILE | SESSIONS", "waiting | 0, 1", "broken |", "socks |")
	})
	t.Run("debug", func(t *testing.T) {
		expectLines(t, pallium(t, "debug"), "PROPERTY | VALUE", fmt.Sprintf("user ID | %d", os.Getuid()),
			"profiles | "+filepath.Dir(path), "runtime directory | "+runtimeDir(t),
			"IP versions | IPv4 IPv6", "slirp4netns | /usr/bin/slirp4netns",
			fmt.Sprintf("session | waiting, index 1, supervisor %d", state.PID))
	})
	t.Run("pyshell", func(t *testing.T) {
		console := func(input string) outcome {
			t.Helper()
			return runCommand(t, palliumCommand("debug", "--pyshell"), input)
		}
		expectLines(t, console("help\n"), "COMMAND | EXPLANATION", "exit | Leave the console.")
		expectLines(t, console("system\nexit\n"), fmt.Sprintf("user ID | %d", os.Getuid()))
		expectLines(t, console("profiles"), "waiting | 0, 1 | none", "socks | | none",
			"misspelled | | invalid profile "+misspelled+": typo: unknown property (supported: chain, network, run, sandbox)")
		expectLines(t, console("session waiting 1\n"), fmt.Sprintf("The supervisor has the process ID %d.", state.PID),
			fmt.Sprintf("0 | %d | %s | %s", state.Chain[0].Netns.PID, state.Chain[0].Netns.FD, state.Chain[0].Netns.Etc))
		got := console("profile socks\n")
		if got.status != 0 || !strings.Contains(got.stdout, `Username: "jane"`) || !strings.Contains(got.stdout, "Password: hidden\n") ||
			strings.Contains(got.stdout, "secret") {
			t.Errorf("got %+v", got)
		}
		console("session waiting 2\n").expect(t, 1, "", "Error: there is no running session with the index 2\n")

		u := newTerminalUser(t, terminal.Size{Rows: 31, Columns: 99})
		f := startProcess(t, palliumCommand("debug", "--pyshell"), u.use)
		u.expect("pallium> ")
		u.enter("unknown\r")
		u.expect("\"help\" shows all commands\r\npallium> ")
		u.enter("\x04") // Ctrl+D
		u.expect("\r\n")
		if status := f.wait(); status != 0 {
			t.Errorf("got the status %d", status)
		}
	})
	t.Run("licenses", func(t *testing.T) {
		got := pallium(t, "licenses")
		if got.status != 0 || got.stderr != "" || !strings.HasPrefix(got.stdout, "=== BEGIN ") || strings.Count(got.stdout, "=== END ") < 5 {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("loglevel", func(t *testing.T) {
		for level, want := range map[string]string{"DEBUG": "DEBUG", "INFO": "INFO WARNING ERROR", "ERROR": "ERROR", "CRITICAL": ""} {
			cmd := exec.Command("pallium", "--loglevel", level, "exec", "--one-shot", "waiting", "true")
			got := runCommand(t, cmd, "")
			if got.status != 0 || got.stdout != "" {
				t.Errorf("%s: got %+v", level, got)
			}
			// A line consists of the date, the time, the level, the process ID and the message.
			for line := range strings.Lines(got.stderr) {
				fields := strings.Fields(line)
				if len(fields) < 5 || level != "DEBUG" && !strings.Contains(want, fields[2]) {
					t.Errorf("%s: got the message %q", level, line)
				}
			}
			if shown := strings.Contains(got.stderr, " DEBUG "); shown != (level == "DEBUG") {
				t.Errorf("%s: got the messages\n%s", level, got.stderr)
			}
		}
		if got := pallium(t, "--loglevel", "LOUD", "list"); got.status != 2 || got.stdout != "" || !strings.Contains(got.stderr, "invalid choice: 'LOUD'") {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("help", func(t *testing.T) {
		calls := map[string]int{"-h": 0, "--help": 0, "": 1, "run": 2, "run a b": 2, "unknown": 2, "list --unknown": 2}
		for _, command := range []string{"run", "shell", "exec", "stop", "cp", "mv", "list", "licenses", "debug"} {
			calls[command+" -h"], calls[command+" --help"] = 0, 0
		}
		for args, status := range calls {
			got := pallium(t, strings.Fields(args)...)
			text, other := got.stdout, got.stderr
			if status == 2 {
				text, other = other, text
			}
			if got.status != status || !strings.HasPrefix(text, "usage: pallium") || other != "" {
				t.Errorf("%q: got %+v, want the status %d", args, got, status)
			}
		}
	})
}

func TestStop(t *testing.T) {
	path := addProfile(t, "stop", waitingProfile)
	// The program ignores all signals that it can ignore.
	addProfile(t, "stubborn", `{"run": {"command": "trap '' INT TERM HUP; echo ready; while true; do sleep 1; done"}}`)
	directory := runtimeDir(t)
	check := newSessionCheck(t)
	expectEnd := func(t *testing.T, f *frontEnd) {
		t.Helper()
		if status := f.wait(); status != 130 || f.text() != "ready\nInterrupted.\n" {
			t.Errorf("the front end has ended with the status %d and the output %q", status, f.text())
		}
	}

	t.Run("first_session", func(t *testing.T) {
		first, second := startWaiting(t, "stop"), startWaiting(t, "--new-session", "stop")
		pallium(t, "stop", "stop").expect(t, 0, "", "")
		// The command waits for the end of the session.
		if paths, err := filepath.Glob(filepath.Join(directory, "profile_*", "session_0")); err != nil || len(paths) > 0 {
			t.Errorf("the session still exists: %v (%v)", paths, err)
		}
		expectSessions(t, "stop", "1")
		expectEnd(t, first)
		pallium(t, "exec", "-s1", "stop", "true").expect(t, 0, "", "")
		pallium(t, "stop", "stop").expect(t, 1, "", "Error: there is no running session with the index 0\n")
		second.end()
	})
	t.Run("session", func(t *testing.T) {
		first, second := startWaiting(t, "stop"), startWaiting(t, "--new-session", "stop")
		pallium(t, "stop", "--session", "1", path).expect(t, 0, "", "")
		expectSessions(t, "stop", "0")
		expectEnd(t, second)
		pallium(t, "stop", "-s0", "stop").expect(t, 0, "", "")
		expectEnd(t, first)
	})
	t.Run("stubborn_program", func(t *testing.T) {
		f := startWaiting(t, "stubborn")
		pallium(t, "stop", "stubborn").expect(t, 0, "", "")
		expectEnd(t, f)
	})
	t.Run("interrupt", func(t *testing.T) {
		running := startWaiting(t, "stop")
		path := filepath.Join(directory, "sessions.lock")
		lock, err := sysutil.OpenLocked(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		f := startPallium(t, "stop", "stop")
		f.whileRunning(func() error { // until pallium waits for the lock
			files, _ := filepath.Glob(fmt.Sprintf("/proc/%d/fd/*", f.cmd.Process.Pid))
			for _, file := range files {
				if target, _ := os.Readlink(file); target == path {
					return nil
				}
			}
			return errors.New("pallium does not use the lock")
		})
		f.signal(syscall.SIGINT)
		if status := f.wait(); status != 130 || f.text() != "Interrupted.\n" {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
		lock.Close()
		expectSessions(t, "stop", "0")
		running.end()
	})
	stopDuringSetup := func(t *testing.T, profile string, change func(*exec.Cmd)) {
		t.Helper()
		f := startProcess(t, palliumCommand("run", profile), change)
		f.whileRunning(func() error {
			// Before the session has this socket, "exec" would start another one.
			if paths, err := filepath.Glob(filepath.Join(directory, "profile_*", "session_0", "control")); err != nil || len(paths) == 0 {
				return fmt.Errorf("there is no session yet (%v)", err)
			}
			return nil
		})
		pallium(t, "exec", profile, "true").expect(t, 1, "", "Error: the session is still being set up\n")
		expectSessions(t, profile, "0")
		pallium(t, "stop", profile).expect(t, 0, "", "")
		if status := f.wait(); status != 130 || f.text() != "Interrupted.\n" {
			t.Errorf("the front end has ended with the status %d and the output %q", status, f.text())
		}
	}
	t.Run("during_setup", func(t *testing.T) {
		// The setup waits for a network stack that never becomes ready.
		programs := t.TempDir()
		program := filepath.Join(programs, "slirp4netns")
		writeFile(t, program, "#!/bin/sh\nexec sleep 1123\n")
		if err := os.Chmod(program, 0o755); err != nil {
			t.Fatal(err)
		}
		addProfile(t, "slow", `{"network": {"force_slirp": true, "slirp_backend": "slirp4netns"}}`)
		stopDuringSetup(t, "slow", func(cmd *exec.Cmd) { cmd.Env = append(os.Environ(), "PATH="+programs+":"+os.Getenv("PATH")) })
	})
	if privileged() {
		t.Run("waiting_for_lock", func(t *testing.T) {
			// Another session changes the network of the host at the moment.
			lock, err := sysutil.OpenLocked(t.Context(), filepath.Join(directory, "network.lock"))
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			stopDuringSetup(t, "stop", nil)
		})
	}
	check.nothingRemains()
}
