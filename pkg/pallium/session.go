package pallium

import (
	"context"
	"os/exec"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/session"
)

// The following errors can be recognized with errors.Is.
var (
	// ErrAlreadyRunning is the reason if a session cannot start, because the profile already has one.
	ErrAlreadyRunning = session.ErrAlreadyRunning
	// ErrTooManySessions is the reason if a profile already has the maximum number of sessions.
	ErrTooManySessions = session.ErrTooManySessions
	// ErrNotFound is the reason if a profile has no running session with the requested index.
	ErrNotFound = session.ErrNotFound
	// ErrStopped is the reason for the end of a session that another process has stopped, for example "pallium stop".
	ErrStopped = session.ErrStopped
)

// Init must be the first call in the main function of every program that starts sessions or commands in them, and in
// TestMain of its tests. The package starts the current program again in order to create namespaces. In the new process,
// Init does not return.
func Init() { reexec.Init() }

// SessionOptions changes how sessions start. The zero value contains the defaults.
type SessionOptions = session.Options

// Question is something that a program of a hop wants to know from the user during the start of a session.
type Question = session.Question

// Session is a running session.
type Session struct {
	session *session.Session
	// stop ends a session that another process has started. It is nil if the current process has started the session.
	stop func() error
}

// Start starts a session of the profile. It ends when Stop is called, or together with the current process. The command
// in the configuration has no effect.
//
// The context applies only to the start. If it fails, nothing is left of the session.
func (p *Profile) Start(ctx context.Context, options SessionOptions) (*Session, error) {
	dirs, err := config.FindDirs()
	if err != nil {
		return nil, err
	}
	s, err := session.Start(ctx, dirs, p.profile, options)
	if err != nil {
		return nil, err
	}
	return &Session{session: s}, nil
}

// Session returns a running session of the profile, which any process of the same user can have started. The first
// session of a profile has the index 0. If there is no such session, the error is [ErrNotFound].
func (p *Profile) Session(ctx context.Context, index int) (*Session, error) {
	dirs, err := config.FindDirs()
	if err != nil {
		return nil, err
	}
	location := p.profile.Location()
	s, err := session.Find(ctx, dirs, location, index)
	if err != nil {
		return nil, err
	}
	stop := func() error { return session.Stop(context.Background(), dirs, location, index) }
	return &Session{session: s, stop: stop}, nil
}

// Sessions returns the sorted indexes of all running sessions of the profile.
func (p *Profile) Sessions(ctx context.Context) ([]int, error) {
	dirs, err := config.FindDirs()
	if err != nil {
		return nil, err
	}
	return session.Running(ctx, dirs, p.profile.Location())
}

// NamedProfile is a file in the profile directory of the current user. The profile can be invalid.
type NamedProfile = session.NamedProfile

// ListProfiles returns all files in the profile directory of the current user, together with their running sessions.
func ListProfiles(ctx context.Context) ([]NamedProfile, error) {
	dirs, err := config.FindDirs()
	if err != nil {
		return nil, err
	}
	return session.Profiles(ctx, dirs)
}

// Index returns the index of the session among those of the profile.
func (s *Session) Index() int { return s.session.Index() }

// PID returns the process ID of the first process in the last namespaces. Tools like nsenter can use it.
func (s *Session) PID() int { return s.session.InitPID() }

// CommandOptions changes how a program runs in a session. The zero value contains the defaults.
type CommandOptions struct {
	// Root runs the program as root. Unless the current user is root, it has no privileges outside the session.
	Root bool
	// Namespace is the index of the namespaces in which the program runs. Each hop has its own ones, and negative numbers
	// count from the end. The default is the last one, whose traffic passes the whole chain.
	Namespace *int
}

// Command returns a command that runs a program in the session. It is similar to [exec.CommandContext], with the
// following exceptions:
//
//   - The program is looked up in the file system of the session. "/proc/self/exe" is always the current program, so that
//     a program can run parts of itself in the session.
//   - The process is a representative of the program. It ends with the same exit status, or with 128 plus the number of the
//     signal that has ended the program. Signals for the process reach the program, except for SIGKILL, which ends both.
//   - If the program cannot be started, the exit status is 125, and standard error contains the reason.
//   - ExtraFiles have no effect.
func (s *Session) Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	return s.CommandWithOptions(ctx, CommandOptions{}, name, args...)
}

// CommandWithOptions is similar to [Session.Command].
func (s *Session) CommandWithOptions(ctx context.Context, options CommandOptions, name string, args ...string) *exec.Cmd {
	namespace := -1
	if options.Namespace != nil {
		namespace = *options.Namespace
	}
	return s.session.Command(ctx, namespace, options.Root, append([]string{name}, args...))
}

// Done returns a channel that is closed when the session has ended for whatever reason. If another process has started
// the session, the result is nil.
func (s *Session) Done() <-chan struct{} {
	if s.stop != nil {
		return nil
	}
	return s.session.Done()
}

// Stop ends the session, together with its programs, and waits until nothing is left of it. If the current process has
// started the session, and it has already ended for another reason, Stop returns that reason, such as [ErrStopped].
func (s *Session) Stop() error {
	if s.stop != nil {
		return s.stop()
	}
	return s.session.Close()
}
