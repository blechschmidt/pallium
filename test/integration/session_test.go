package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vishvananda/netlink"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/supervisor"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// The tests of the namespaces use a session of their own, which consists of the same parts as those of pallium: a front
// end, a supervisor and two sets of namespaces.

const (
	sessionRole  = "test-session"
	frontEndRole = "test-front-end"

	// supervisorEnv tells the test program that it is only root in a user namespace.
	supervisorEnv = "PALLIUM_TEST_SUPERVISOR"

	// waitTime limits how long a test waits for something that should happen soon. Without hardware virtualization, the
	// virtual machine is slow, in particular if the computer has other work to do. The limits in scripts have to be shorter.
	waitTime = 90 * time.Second
	// pollInterval is the time between two attempts.
	pollInterval = 50 * time.Millisecond

	// The two sets of a session are connected by a pair of interfaces with these names and addresses.
	linkName      = "link"
	firstAddress  = "10.77.0.1"
	secondAddress = "10.77.0.2"
	// greeting is what a TCP server on port 7 of the second set answers.
	greeting = "hello from the supervisor"
)

func init() {
	supervisor.Register(sessionRole, runSession)
	reexec.Register(frontEndRole, func(args []string) int {
		status, err := runFrontEnd(args[0])
		switch {
		case err != nil:
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 1
		case status.Signaled():
			return 128 + int(status.Signal())
		default:
			return status.ExitStatus()
		}
	})
}

// privileged says whether the process has root privileges on the system, and not only in a user namespace.
func privileged() bool { return os.Getuid() == 0 && os.Getenv(supervisorEnv) == "" }

// asSupervisor says whether the current process can create sets of namespaces, as the supervisor of a session does.
// Without root privileges, it runs the whole test again as root in a user namespace, and returns false.
func asSupervisor(t *testing.T) bool {
	t.Helper()
	if os.Getuid() == 0 {
		return true
	}
	cmd := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.v", "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), supervisorEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{}
	sysutil.MapUser(cmd.SysProcAttr, security.User{}, security.User{UID: os.Getuid(), GID: os.Getgid()})
	out, err := cmd.CombinedOutput()
	// Because of the prefix, the harness does not count the results twice.
	t.Logf("As root in a user namespace:\n| %s", strings.ReplaceAll(strings.TrimSpace(string(out)), "\n", "\n| "))
	if err != nil {
		t.Errorf("the test has failed in a user namespace: %v", err)
	}
	return false
}

// createSet creates a set of namespaces, which is removed at the end of the test.
func createSet(t *testing.T, config netns.Config) *netns.Namespace {
	t.Helper()
	config.UserNamespace = !privileged()
	ctx, cancel := context.WithTimeout(t.Context(), waitTime)
	defer cancel()
	set, err := netns.Create(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := set.Close(); err != nil {
			t.Error(err)
		}
	})
	return set
}

// starter starts a program, for example with netns.Join.
type starter func(context.Context, netns.Program) (*netns.Process, error)

// run runs a program and returns everything that it and its children have written, and its status from exitStatus.
func run(t *testing.T, start starter, program netns.Program) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), waitTime) // also during the cleanup
	defer cancel()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	program.Stdout, program.Stderr = write, write
	if program.Env == nil {
		program.Env = os.Environ()
	}
	process, err := start(ctx, program)
	write.Close()
	if err != nil {
		t.Fatalf("%q: %v", program.Args, err)
	}
	defer process.Close()
	read.SetReadDeadline(time.Now().Add(waitTime))
	content, err := io.ReadAll(read)
	if err != nil {
		t.Fatalf("%q: %v\n%s", program.Args, err, content)
	}
	status, err := process.Wait()
	if err != nil {
		t.Fatalf("%q: %v\n%s", program.Args, err, content)
	}
	return strings.TrimSpace(string(content)), exitStatus(status)
}

// exitStatus returns the exit status of a process, or the negative number of the signal that has ended it.
func exitStatus(status syscall.WaitStatus) int {
	if status.Signaled() {
		return -int(status.Signal())
	}
	return status.ExitStatus()
}

// shell runs a shell script as root in a set of namespaces and returns its output. The script must not fail.
func shell(t *testing.T, start starter, script string) string {
	t.Helper()
	return shellAs(t, start, nil, script)
}

func shellAs(t *testing.T, start starter, user *netns.User, script string) string {
	t.Helper()
	out, status := run(t, start, netns.Program{Args: []string{"sh", "-ec", script}, User: user})
	if status != 0 {
		t.Fatalf("the script %q has failed with the status %d:\n%s", script, status, out)
	}
	return out
}

// eventually waits until a function returns nil.
func eventually(t *testing.T, check func() error) {
	t.Helper()
	eventuallyWithin(t, waitTime, check)
}

func eventuallyWithin(t *testing.T, limit time.Duration, check func() error) {
	t.Helper()
	for deadline := time.Now().Add(limit); ; time.Sleep(pollInterval) {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

// tester returns the unprivileged user on whose behalf programs run.
func tester(t *testing.T) *netns.User {
	t.Helper()
	if !privileged() {
		if os.Getuid() == 0 {
			t.Fatal("only the front end knows the user")
		}
		return &netns.User{UID: os.Getuid(), GID: os.Getgid()}
	}
	account := lookupTester(t)
	return &netns.User{UID: int(account.Uid), GID: int(account.Gid), Groups: []int{int(account.Gid)}}
}

// originalUser returns an unprivileged user in a test for which [asSupervisor] returns true. If the test runs as root in a
// user namespace, this is the user who has started it.
func originalUser(t *testing.T) *netns.User {
	t.Helper()
	if privileged() {
		return tester(t)
	}
	var user netns.User
	for path, id := range map[string]*int{"/proc/self/uid_map": &user.UID, "/proc/self/gid_map": &user.GID} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var inside int
		if _, err := fmt.Sscan(string(content), &inside, id); err != nil {
			t.Fatalf("cannot read %s: %v", path, err)
		}
	}
	return &user
}

// sessionConfig describes a session with two sets of namespaces, which are connected with each other.
type sessionConfig struct {
	// Privileged says whether the session has root privileges, which the supervisor cannot find out.
	Privileged bool
	// Directory contains the state of all sessions.
	Directory string
	// Sets contain what differs between the tests. The session adds the rest.
	Sets [2]netns.Config
	// Exposed says that the programs can see the state of the sessions, which is hidden otherwise.
	Exposed bool
	// Helper is a shell script that runs outside of the sets.
	Helper string
	// FailAfter is the step of the setup after which the session fails.
	FailAfter string
	// PauseAfter is the step after which the session creates the file pausedName and waits for its cancellation.
	PauseAfter string
}

// sessionSteps are the steps of the setup in their order.
var sessionSteps = []string{"directory", "first set", "second set", "links", "helper", "server", "socket"}

const (
	pausedName = "paused"
	infoName   = "session.json"
)

// sessionInfo is what the front end needs to know about a session.
type sessionInfo struct {
	Supervisor int
	Inits      [2]int
	Socket     string
}

func newSessionConfig(t *testing.T) sessionConfig {
	t.Helper()
	return sessionConfig{
		Privileged: privileged(), Directory: runtimeDirectory(t),
		// The shell is the leader of its process group. The other member, which ignores SIGTERM, has to end as well.
		Helper: "trap '' TERM; sleep 1000 & trap - TERM; wait",
	}
}

// runtimeDirectory returns a new directory at the place where pallium keeps the state of its sessions.
func runtimeDirectory(t *testing.T) string {
	t.Helper()
	parent := "/run"
	if !privileged() {
		parent = os.Getenv("XDG_RUNTIME_DIR")
	}
	directory, err := os.MkdirTemp(parent, "pallium-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	})
	return directory
}

// runSession runs in the supervisor.
func runSession(ctx context.Context, config sessionConfig, session *supervisor.Session) error {
	var directory string
	var sets [2]*netns.Namespace
	createSet := func(i int) func() error {
		return func() (err error) {
			set := config.Sets[i]
			set.UserNamespace = !config.Privileged
			if !config.Exposed {
				set.RuntimeDir = config.Directory
			}
			set.EtcDir = filepath.Join(directory, fmt.Sprint("etc-", i))
			if err := os.Mkdir(set.EtcDir, 0o700); err != nil {
				return err
			}
			if sets[i], err = netns.Create(ctx, set); err != nil {
				return err
			}
			session.Add(sets[i].Close)
			return nil
		}
	}
	steps := map[string]func() error{
		"directory": func() (err error) {
			if directory, err = os.MkdirTemp(config.Directory, "pallium-"); err == nil {
				session.Add(func() error { return os.RemoveAll(directory) })
			}
			return err
		},
		"first set":  createSet(0),
		"second set": createSet(1),
		"links": func() error {
			if config.Privileged {
				if err := connectHost(sets[0]); err != nil {
					return err
				}
			}
			return connectSets(sets[0], sets[1])
		},
		"helper": func() error {
			helper, err := sysutil.Start(exec.Command("sh", "-c", config.Helper))
			if err != nil {
				return err
			}
			session.Add(func() error { return helper.Stop(time.Second) })
			return nil
		},
		"server": func() error { return serveGreeting(sets[1], session) },
		"socket": func() error {
			find := func(index int) (*netns.Namespace, error) {
				if index < 0 || index >= len(sets) {
					return nil, fmt.Errorf("the session has no set %d", index)
				}
				return sets[index], nil
			}
			socket, err := netns.Listen(filepath.Join(directory, "control"), netns.Handler{Find: find})
			if err != nil {
				return err
			}
			session.Add(socket.Close)
			return nil
		},
	}
	for _, name := range sessionSteps {
		if err := steps[name](); err != nil {
			return err
		}
		switch name {
		case config.FailAfter:
			return fmt.Errorf("the test wants the session to fail after the step %q", name)
		case config.PauseAfter:
			paused := filepath.Join(config.Directory, pausedName)
			if err := os.WriteFile(paused, nil, 0o600); err != nil {
				return err
			}
			session.Add(func() error { return os.Remove(paused) })
			<-ctx.Done()
			return ctx.Err()
		}
	}

	info := sessionInfo{Supervisor: os.Getpid(), Inits: [2]int{sets[0].PID(), sets[1].PID()}, Socket: filepath.Join(directory, "control")}
	content, err := json.Marshal(info)
	if err != nil {
		return err
	}
	infoPath := filepath.Join(config.Directory, infoName)
	session.Add(func() error { return os.Remove(infoPath) })
	if err := os.WriteFile(infoPath, content, 0o600); err != nil {
		return err
	}
	if err := session.Ready(info); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return nil
	case <-sets[0].Done():
	case <-sets[1].Done():
	}
	return errors.New("an init process has ended unexpectedly")
}

// connectSets connects two sets with a pair of virtual interfaces.
func connectSets(first, second *netns.Namespace) error {
	firstLinks, err := first.Netlink()
	if err != nil {
		return err
	}
	defer firstLinks.Close()
	secondLinks, err := second.Netlink()
	if err != nil {
		return err
	}
	defer secondLinks.Close()

	attributes := netlink.NewLinkAttrs()
	attributes.Name = linkName
	veth := &netlink.Veth{LinkAttrs: attributes, PeerName: linkName, PeerNamespace: netlink.NsPid(second.PID())}
	if err := firstLinks.LinkAdd(veth); err != nil {
		return fmt.Errorf("cannot connect the sets: %w", err)
	}
	for _, end := range []struct {
		links   *netlink.Handle
		address string
	}{{firstLinks, firstAddress}, {secondLinks, secondAddress}} {
		link, err := end.links.LinkByName(linkName)
		if err != nil {
			return err
		}
		address, err := netlink.ParseAddr(end.address + "/24")
		if err != nil {
			return err
		}
		if err := errors.Join(end.links.AddrAdd(link, address), end.links.LinkSetUp(link)); err != nil {
			return fmt.Errorf("cannot configure the interface with the address %s: %w", end.address, err)
		}
	}
	return nil
}

// connectHost creates a pair of virtual interfaces between the host and a set. Nothing removes it explicitly, because it
// has to disappear together with the namespace. The kernel does this in the background, so the interface of the previous
// session can still exist. The name therefore contains the ID of the supervisor, which is another one for each session.
func connectHost(set *netns.Namespace) error {
	attributes := netlink.NewLinkAttrs()
	attributes.Name = fmt.Sprint("pmhost", os.Getpid())
	err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attributes, PeerName: "uplink", PeerNamespace: netlink.NsPid(set.PID())})
	if err != nil {
		return fmt.Errorf("cannot connect the host with the first set: %w", err)
	}
	return nil
}

// serveGreeting starts a server that runs in the supervisor, but can only be reached in the network of a set.
func serveGreeting(set *netns.Namespace, session *supervisor.Session) error {
	var listener net.Listener
	err := set.Do(func() (err error) {
		listener, err = net.Listen("tcp", net.JoinHostPort(secondAddress, "7"))
		return err
	})
	if err != nil {
		return err
	}
	session.Add(listener.Close)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			fmt.Fprintln(conn, greeting)
			conn.Close()
		}
	}()
	return nil
}

// startSession starts a session with the test as its front end. It ends together with the test.
func startSession(t *testing.T, config sessionConfig) sessionInfo {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), waitTime)
	defer cancel()
	var info sessionInfo
	session, err := supervisor.Start(ctx, sessionRole, config, &info, supervisor.Dialog{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := session.Stop(waitTime); err != nil {
			t.Error(err)
		}
	})
	return info
}

// join returns a function that starts programs in one of the two sets of a session.
func (i sessionInfo) join(index int) starter {
	return func(ctx context.Context, program netns.Program) (*netns.Process, error) {
		return netns.Join(ctx, i.Socket, index, program)
	}
}

// frontEndConfig is what "pallium run" gets from its arguments and from the profile.
type frontEndConfig struct {
	Session sessionConfig
	Index   int // the set in which the program runs
	Program netns.Program
}

// runFrontEnd does the same as "pallium run".
func runFrontEnd(argument string) (syscall.WaitStatus, error) {
	var config frontEndConfig
	if err := json.Unmarshal([]byte(argument), &config); err != nil {
		return 0, err
	}
	var session *supervisor.Supervisor
	status, err := netns.RunInForeground(context.Background(), config.Program,
		func(ctx context.Context, program netns.Program) (_ *netns.Process, err error) {
			var info sessionInfo
			if session, err = supervisor.Start(ctx, sessionRole, config.Session, &info, supervisor.Dialog{}); err != nil {
				return nil, err
			}
			return info.join(config.Index)(ctx, program)
		})
	if session != nil {
		err = errors.Join(err, session.Stop(waitTime))
	}
	return status, err
}

// frontEnd is a front end that runs as a separate process.
type frontEnd struct {
	t      *testing.T
	config frontEndConfig // empty if the front end is pallium
	cmd    *exec.Cmd
	output string // path of the file with the output
	ended  chan struct{}
	// patience limits how long the test waits for the end of the front end, or for something that happens before.
	patience time.Duration
}

// script returns the configuration for a front end that runs a shell script in the second set, as root there.
func (c sessionConfig) script(script string) frontEndConfig {
	return frontEndConfig{Session: c, Index: 1, Program: netns.Program{Args: []string{"sh", "-c", script}, Env: os.Environ()}}
}

// startFrontEnd starts a front end. The function can change the command, for example to use a terminal. By default, the
// output goes to a file.
func startFrontEnd(t *testing.T, config frontEndConfig, change func(*exec.Cmd)) *frontEnd {
	t.Helper()
	argument, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	f := startProcess(t, reexec.Command(frontEndRole, string(argument)), change)
	f.config = config
	return f
}

// startProcess starts a command as a front end.
func startProcess(t *testing.T, cmd *exec.Cmd, change func(*exec.Cmd)) *frontEnd {
	t.Helper()
	output, err := os.Create(filepath.Join(t.TempDir(), "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	f := &frontEnd{t: t, cmd: cmd, output: output.Name(), ended: make(chan struct{}), patience: waitTime}
	f.cmd.Stdout, f.cmd.Stderr = output, output
	if change != nil {
		change(f.cmd)
	}
	if err := f.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		f.cmd.Wait()
		close(f.ended)
	}()
	t.Cleanup(func() {
		f.cmd.Process.Kill()
		<-f.ended
		if !t.Failed() {
			return
		}
		text := f.text()
		if !utf8.ValidString(text) || strings.Contains(text, "\x00") { // for example a recording of sound
			text = fmt.Sprintf("%d bytes that are not text", len(text))
		}
		t.Logf("The front end has written:\n%s", text)
	})
	return f
}

// text returns what the front end and the program have written so far.
func (f *frontEnd) text() string {
	f.t.Helper()
	content, err := os.ReadFile(f.output)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(content)
}

// signal sends a signal to the front end.
func (f *frontEnd) signal(signal syscall.Signal) {
	f.t.Helper()
	if err := f.cmd.Process.Signal(signal); err != nil {
		f.t.Fatal(err)
	}
}

// wait waits for the end of the front end and returns its exit status, which is negative after a signal.
func (f *frontEnd) wait() int {
	f.t.Helper()
	select {
	case <-f.ended:
	case <-time.After(f.patience):
		f.t.Fatal("the front end does not end")
	}
	return exitStatus(f.cmd.ProcessState.Sys().(syscall.WaitStatus))
}

// whileRunning waits until a function returns nil. The front end must not end before that.
func (f *frontEnd) whileRunning(check func() error) {
	f.t.Helper()
	eventuallyWithin(f.t, f.patience, func() error {
		select {
		case <-f.ended:
			f.t.Fatalf("the front end has ended with the status %d", f.wait())
		default:
		}
		return check()
	})
}

// waitForText waits until the output contains a text.
func (f *frontEnd) waitForText(text string) {
	f.t.Helper()
	f.whileRunning(func() error {
		if !strings.Contains(f.text(), text) {
			return fmt.Errorf("the output does not contain %q", text)
		}
		return nil
	})
}

// waitForInfo waits until the session is ready.
func (f *frontEnd) waitForInfo() sessionInfo {
	f.t.Helper()
	var info sessionInfo
	f.whileRunning(func() error {
		content, err := os.ReadFile(filepath.Join(f.config.Session.Directory, infoName))
		if err != nil {
			return err
		}
		return json.Unmarshal(content, &info)
	})
	return info
}
