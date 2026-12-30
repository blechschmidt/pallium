package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/logging"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/supervisor"
	"github.com/blechschmidt/pallium/internal/tunnel"
)

const supervisorRole = "supervisor"

// noticeDelay is the time after which the user gets to know why the end of a session takes so long.
const noticeDelay = 3 * time.Second

func init() {
	supervisor.Register(supervisorRole, supervise)
}

// ErrStopped is the reason if a session has ended because of a request, for example with "pallium stop".
var ErrStopped = errors.New("the session has been stopped")

// The following types are messages between the front end and the supervisor.
type (
	// plan is everything that the supervisor has to know about the session.
	plan struct {
		// RuntimeDir contains the state of all sessions.
		RuntimeDir ipc.Bytes
		// ProfileDir contains the state of the sessions of the profile.
		ProfileDir ipc.Bytes
		// Location is that of the profile.
		Location ipc.Bytes
		// Another permits a session in addition to those that the profile already has.
		Another bool
		// Root says whether the user has root privileges. The supervisor always sees itself as root.
		Root bool
		User security.User
		// Owner is the user on whose behalf pallium runs, see [security.RealUser].
		Owner security.User
		// TrustedFiles contains what the supervisor cannot find out itself without root privileges.
		TrustedFiles []tunnel.File
		// Config is the configuration of the profile without the chain, which is encoded separately.
		Config config.Config
		Chain  json.RawMessage
		// Account is the identity of the programs in the sandbox.
		Account sandbox.Account
		// Homes is the directory with the home directories of the virtual users.
		Homes ipc.Bytes
		// Hidden contains the directories that programs in the sandbox must not access.
		Hidden []ipc.Bytes
		// Programs contains the paths of external programs: those from the global configuration, and those of programs that are
		// part of pallium.
		Programs map[string]ipc.Bytes
		// TorDirectory is the directory of the program "tor" in Programs if it is part of pallium.
		TorDirectory ipc.Bytes
		LogLevel     slog.Level
		// Quiet hides the output of the programs that hops use, unless a hop has a setting of its own.
		Quiet bool
		// CaptureDir is a directory for recordings of all packets. If it is empty, there are none.
		CaptureDir ipc.Bytes
		// CanAsk says that the user can answer questions during the setup.
		CanAsk bool
	}

	// information describes the session when the setup is complete.
	information struct {
		Index int
		State state
	}
)

func (p plan) programs() map[string]string {
	programs := make(map[string]string, len(p.Programs))
	for name, path := range p.Programs {
		programs[name] = string(path)
	}
	return programs
}

// supervise is the main function of the supervisor.
func supervise(parent context.Context, p plan, resources *supervisor.Session) error {
	logging.SetUp(p.LogLevel)
	// The cause of the end determines what the user gets to know.
	ctx, end := context.WithCancelCause(context.WithoutCancel(parent))
	defer end(nil)
	defer context.AfterFunc(parent, func() {
		if context.Cause(parent) == context.Canceled {
			end(context.Canceled) // The front end has ended, or it does not need the session any more.
		} else {
			end(ErrStopped) // The supervisor has got a signal.
		}
	})()

	err := runSession(ctx, end, p, resources)
	switch cause := context.Cause(ctx); cause {
	case nil:
		slog.Debug("the setup has failed", "error", err)
		return err
	case context.Canceled:
		slog.Debug("the session ends")
		return nil
	default: // If this happens during the setup, err is only a consequence.
		slog.Debug("the session ends", "reason", cause)
		return cause
	}
}

// runSession sets up the session and waits until the context is cancelled. It calls the function end if there is a
// reason for the end of the session.
func runSession(ctx context.Context, end context.CancelCauseFunc, p plan, resources *supervisor.Session) error {
	hopsOfProfile, err := hops.Unmarshal(p.Chain)
	if err != nil {
		return err
	}
	runtimeDir := string(p.RuntimeDir)
	var ready namespaceList
	handler := netns.Handler{Find: ready.find, Stop: func() { end(ErrStopped) }}
	directory, index, err := create(ctx, ProfileDir(p.ProfileDir), p.Another, handler, &resources.Cleanup)
	if err != nil {
		return err
	}
	slog.Debug("the session starts", "index", index, "directory", string(directory))
	restrictions, err := sandbox.New(ctx, sandbox.Settings{
		Config: p.Config.Sandbox, Root: p.Root, Account: p.Account, Homes: string(p.Homes), Hidden: ipc.Convert[string](p.Hidden),
		State: runtimeDir, Programs: p.programs(),
	})
	if err != nil {
		return err
	}
	warn := func(warnings []string) {
		for _, warning := range warnings {
			slog.Warn(warning)
		}
	}
	warn(restrictions.Warnings())
	resources.Cleanup.Add(func() error { warn(restrictions.Close()); return nil }) // The namespaces end before that.

	desktop, err := connectDesktop(ctx, p, directory, &resources.Cleanup)
	if err != nil {
		return err
	}

	c := &chain{
		plan: p, runtimeDir: runtimeDir, directory: directory, hops: completeChain(hopsOfProfile), sandbox: restrictions, desktop: desktop,
		end: end, cleanup: &resources.Cleanup, input: resources.Input,
	}
	if p.CanAsk {
		c.ask = resources.Ask
	}
	if err := c.connect(ctx); err != nil {
		return err
	}
	if err := desktop.complete(ctx, c.sets[len(c.sets)-1]); err != nil {
		return err
	}
	ready.set(c.sets)
	s := state{
		PID: os.Getpid(), Profile: string(p.Location), Workdir: p.Config.Sandbox.Workdir, Account: p.Account, Desktop: desktop.access(),
	}
	for i, set := range c.sets {
		s.Chain = append(s.Chain, hopState{netnsState{PID: set.PID(), FD: fmt.Sprintf("/proc/%d/ns/net", set.PID()), Etc: c.etcDir(i)}})
	}
	if err := directory.writeState(s); err != nil {
		return err
	}
	for i, set := range c.sets {
		go func() {
			<-set.Done()
			end(fmt.Errorf("the namespaces of hop %d have ended unexpectedly", i))
		}()
	}
	slog.Debug("the session is ready")
	if err := resources.Ready(information{Index: index, State: s}); err != nil {
		return err
	}
	<-ctx.Done()
	time.AfterFunc(noticeDelay, func() {
		slog.Info("The session ends as soon as its programs have ended and the last data that they have sent has arrived.")
	})
	return nil
}

// namespaceList contains the sets of namespaces of the session as soon as the setup is complete.
type namespaceList struct {
	mu   sync.Mutex
	sets []*netns.Namespace
}

func (l *namespaceList) set(sets []*netns.Namespace) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sets = sets
}

// find returns the set with the given index. Negative indexes count from the end.
func (l *namespaceList) find(index int) (*netns.Namespace, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := len(l.sets)
	if count == 0 {
		return nil, errBeingSetUp
	}
	if index < -count || index >= count {
		return nil, fmt.Errorf("there is no network namespace with the index %d: the session has those from 0 to %d, and negative "+
			"indexes count from the end", index, count-1)
	}
	if index < 0 {
		index += count
	}
	return l.sets[index], nil
}
