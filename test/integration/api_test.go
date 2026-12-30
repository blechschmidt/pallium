package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	api "github.com/blechschmidt/pallium/pkg/pallium"
)

// description is what a program in a session finds out about itself.
type description struct {
	Args      []string
	Variable  string
	Directory string
	Input     string
	UID       int
	Network   string
}

func init() {
	// These functions of the test program run in a session.
	helpers["describe"] = func() error {
		input, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		directory, err := os.Getwd()
		if err != nil {
			return err
		}
		network, err := os.Readlink("/proc/self/ns/net")
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(description{os.Args[1:], os.Getenv("VARIABLE"), directory, string(input), os.Getuid(), network})
	}
	helpers["fail"] = func() error { return errors.New("the reason") }
}

// inSession returns a command that runs one of the helpers in a session.
func inSession(ctx context.Context, session *api.Session, helper string, args ...string) *exec.Cmd {
	cmd := session.Command(ctx, "/proc/self/exe", args...)
	cmd.Env = append(os.Environ(), helperEnv+"="+helper)
	return cmd
}

// networkOfProcess returns the network namespace of a process.
func networkOfProcess(t *testing.T, pid int) string {
	t.Helper()
	namespace, err := namespaceOf(pid, "net")
	if err != nil {
		t.Fatal(err)
	}
	return namespace
}

// TestAPI uses the Go package instead of the program pallium.
func TestAPI(t *testing.T) {
	path := addProfile(t, "api", `{"network": {"chain": [{"type": "dummy"}, {"type": "dummy"}]}}`)
	profile, err := api.LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T, options api.SessionOptions) *api.Session {
		t.Helper()
		session, err := profile.Start(t.Context(), options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Stop() })
		return session
	}

	t.Run("session", func(t *testing.T) {
		check := newSessionCheck(t)
		created, err := api.NewProfile(api.Config{})
		if err != nil {
			t.Fatal(err)
		}
		session, err := created.Start(t.Context(), api.SessionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		network := networkOfProcess(t, session.PID())
		if network == ownNetwork(t) {
			t.Error("the session uses the network of the host")
		}
		if out, err := session.Command(t.Context(), "readlink", "/proc/self/ns/net").Output(); err != nil || string(out) != network+"\n" {
			t.Errorf("the program uses the network %q (%v), want %s", out, err, network)
		}
		select {
		case <-session.Done():
			t.Error("the session has already ended")
		default:
		}
		for range 2 {
			if err := session.Stop(); err != nil {
				t.Error(err)
			}
		}
		<-session.Done()
		check.nothingRemains()
	})

	t.Run("run", func(t *testing.T) {
		session := start(t, api.SessionOptions{})
		directory := t.TempDir()
		cmd := inSession(t.Context(), session, "describe", "a b", "")
		cmd.Env, cmd.Dir, cmd.Stdin = append(cmd.Env, "VARIABLE=value"), directory, strings.NewReader("input")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		var got description
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		network := networkOfProcess(t, session.PID())
		if want := (description{[]string{"a b", ""}, "value", directory, "input", os.Getuid(), network}); !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, want %+v", got, want)
		}

		// Another user or other namespaces
		if out, err := session.CommandWithOptions(t.Context(), api.CommandOptions{Root: true}, "id", "-u").Output(); err != nil || string(out) != "0\n" {
			t.Errorf("got the user ID %q (%v)", out, err)
		}
		first := networkOfProcess(t, stateOf(t, path, 0).Chain[0].Netns.PID)
		for index, want := range map[int]string{0: first, 1: network, -1: network, -2: first} {
			cmd := session.CommandWithOptions(t.Context(), api.CommandOptions{Namespace: &index}, "readlink", "/proc/self/ns/net")
			if out, err := cmd.Output(); err != nil || string(out) != want+"\n" {
				t.Errorf("namespace %d: got the network %q (%v), want %s", index, out, err, want)
			}
		}

		for script, want := range map[string]int{"exit 0": 0, "exit 3": 3, "kill -TERM $$": 143} {
			cmd := session.Command(t.Context(), "sh", "-c", script)
			cmd.Run()
			if status := cmd.ProcessState.ExitCode(); status != want {
				t.Errorf("%s: got the status %d, want %d", script, status, want)
			}
		}

		// The program ends together with the context.
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cmd = session.Command(ctx, "sh", "-c", "trap '' TERM HUP INT; echo ready; while true; do sleep 1; done")
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(output, make([]byte, len("ready"))); err != nil {
			t.Fatal(err)
		}
		count := func() string {
			out, _ := session.Command(t.Context(), "pgrep", "--count", "--exact", "sleep").Output()
			return strings.TrimSpace(string(out))
		}
		eventually(t, func() error {
			if got := count(); got != "1" {
				return fmt.Errorf("the program has %s children", got)
			}
			return nil
		})
		cancel()
		if err := cmd.Wait(); err == nil {
			t.Error("no error after the end of the context")
		}
		eventually(t, func() error {
			if got := count(); got != "0" {
				return errors.New("the program still runs")
			}
			return nil
		})
	})

	t.Run("error", func(t *testing.T) {
		check := newSessionCheck(t)
		session := start(t, api.SessionOptions{})
		for name, test := range map[string]struct {
			cmd    *exec.Cmd
			status int
			stderr string
		}{
			"function":        {inSession(t.Context(), session, "fail"), 1, "the reason\n"},
			"missing program": {session.Command(t.Context(), "/nonexistent"), 125, "Error: cannot start /nonexistent: stat /nonexistent: no such file or directory\n"},
			"missing namespace": {
				session.CommandWithOptions(t.Context(), api.CommandOptions{Namespace: new(2)}, "true"), 125,
				"Error: cannot join the session: there is no network namespace with the index 2: the session has those from 0 to 1, and " +
					"negative indexes count from the end\n",
			},
		} {
			_, err := test.cmd.Output()
			exit, ok := errors.AsType[*exec.ExitError](err)
			if !ok || exit.ExitCode() != test.status || string(exit.Stderr) != test.stderr {
				t.Errorf("%s: got the error %v with the text %q", name, err, exit.Stderr)
			}
		}

		if _, err := profile.Start(t.Context(), api.SessionOptions{}); !errors.Is(err, api.ErrAlreadyRunning) || err.Error() != "the profile is already running" {
			t.Errorf("got the error %v for a second session", err)
		}
		if _, err := profile.Session(t.Context(), 1); !errors.Is(err, api.ErrNotFound) {
			t.Errorf("got the error %v for a session that does not exist", err)
		}
		invalid, err := api.ParseProfile([]byte(
			`{"network": {"force_slirp": true, "slirp_backend": "external", "outbound_interface": "lo"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := invalid.Start(t.Context(), api.SessionOptions{}); err == nil {
			t.Error("no error for settings that do not work together")
		} else if _, ok := errors.AsType[*api.InvalidError](err); !ok {
			t.Errorf("got the error %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := profile.Start(ctx, api.SessionOptions{Another: true}); !errors.Is(err, context.Canceled) {
			t.Errorf("got the error %v for a cancelled context", err)
		}
		if err := session.Stop(); err != nil {
			t.Error(err)
		}
		_, err = session.Command(t.Context(), "true").Output()
		exit, ok := errors.AsType[*exec.ExitError](err)
		if want := "Error: cannot join the session: the session is not running\n"; !ok || exit.ExitCode() != 125 || string(exit.Stderr) != want {
			t.Errorf("got the error %v for a command after the end of the session", err)
		}
		check.nothingRemains()
	})

	t.Run("options", func(t *testing.T) {
		first, second := start(t, api.SessionOptions{Another: true}), start(t, api.SessionOptions{Another: true, Quiet: true})
		if first.Index() != 0 || second.Index() != 1 || first.PID() == second.PID() {
			t.Errorf("got the indexes %d and %d", first.Index(), second.Index())
		}
		directory, want := t.TempDir(), 4 // one for each end of two links
		if os.Getuid() != 0 {
			want-- // One end is a network stack in user space.
		}
		start(t, api.SessionOptions{Another: true, CaptureDir: directory})
		if paths, err := filepath.Glob(filepath.Join(directory, "*.pcap")); err != nil || len(paths) != want {
			t.Errorf("got the files %v (%v), want %d", paths, err, want)
		}
	})

	t.Run("running", func(t *testing.T) {
		addProfile(t, "api-command", waitingProfile)
		f := startWaiting(t, "api-command")
		path := addProfile(t, "api-command.yml", "{}") // The session belongs to the name of the profile.
		profiles, err := api.ListProfiles(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(profiles, func(p api.NamedProfile) bool { return p.Name == "api-command" })
		if i < 0 || profiles[i].Path != path || !slices.Equal(profiles[i].Sessions, []int{0}) {
			t.Fatalf("got the profiles %+v", profiles)
		}
		other, err := api.LoadProfile(profiles[i].Path)
		if err != nil {
			t.Fatal(err)
		}
		if indexes, err := other.Sessions(t.Context()); err != nil || !slices.Equal(indexes, []int{0}) {
			t.Errorf("got the sessions %v (%v)", indexes, err)
		}
		session, err := other.Session(t.Context(), 0)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := session.Command(t.Context(), "readlink", "/proc/self/ns/net").Output(); err != nil || string(out) != networkOfProcess(t, session.PID())+"\n" {
			t.Errorf("got the network %q (%v)", out, err)
		}
		if session.Done() != nil {
			t.Error("the end of a session of another process cannot be noticed")
		}
		if err := session.Stop(); err != nil {
			t.Error(err)
		}
		if status := f.wait(); status != 130 {
			t.Errorf("the front end has ended with the status %d", status)
		}
	})

	t.Run("stopped", func(t *testing.T) {
		session := start(t, api.SessionOptions{})
		pallium(t, "stop", "api").expect(t, 0, "", "")
		<-session.Done()
		if err := session.Stop(); !errors.Is(err, api.ErrStopped) || err.Error() != "the session has been stopped" {
			t.Errorf("got the error %v", err)
		}

		session = start(t, api.SessionOptions{})
		kill(t, stateOf(t, path, 0).PID, syscall.SIGKILL)
		<-session.Done()
		if err := session.Stop(); err == nil || errors.Is(err, api.ErrStopped) {
			t.Errorf("got the error %v", err)
		}
	})
}
