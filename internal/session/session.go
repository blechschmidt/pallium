package session

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/logging"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/supervisor"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/tunnel"
)

// endTimeout is the time that a session has to end. The programs in each of its namespaces have a few seconds.
const endTimeout = time.Minute

// Session is a running session of a profile.
type Session struct {
	directory  Dir
	index      int
	state      state
	supervisor *supervisor.Supervisor // nil if another process has started the session
	programs   bundled
}

// Options change how a session starts.
type Options struct {
	// Another permits a session in addition to those that the profile already has.
	Another bool
	// Quiet hides messages about the setup and the output of the programs that hops use, like the property run.quiet of the
	// profile.
	Quiet bool
	// CaptureDir is an existing directory in which the packets of all links are recorded. If it is empty, there are no
	// recordings.
	CaptureDir string
	// Ask asks the user a question from one of the programs that hops use, for example for the password of an SSH server, and
	// returns the answer. This happens only during the start, and the context ends if nobody needs the answer any more. If it
	// is nil, there is nobody whom the programs could ask.
	Ask func(ctx context.Context, question Question) (string, error)
	// Input is the standard input for the scripts of the profile, which can ask for a password, for example. If it is nil,
	// they do not get any. If it is a terminal, a script that has been interrupted can leave it in another mode.
	Input *os.File
}

// Question is a question for the user.
type Question = supervisor.Question

// Start starts a session of a profile. It ends when the caller closes it, or together with the current process.
//
// The context applies only to the setup. If the setup fails, nothing is left of the session. The error is
// [ErrAlreadyRunning] if the profile already has a session, and [ErrStopped] if another process has stopped the session
// before it was complete.
func Start(ctx context.Context, dirs config.Dirs, profile *config.Profile, options Options) (_ *Session, err error) {
	root := security.IsRoot()
	if err := checkSupport(profile.Config, root); err != nil {
		return nil, &config.InvalidError{Path: profile.Path(), Err: err}
	}
	if s := profile.Config.Sandbox; root && sandbox.RestrictsFiles(s) && s.User == "" {
		slog.Warn("The programs run as root, so the sandbox does not protect the system from them. Set the property \"user\" of the " +
			"sandbox, or start pallium without root privileges.")
	}
	if paths := sandbox.Unavailable(profile.Config.Sandbox); len(paths) > 0 {
		slog.Warn("With gVisor, programs cannot use the devices and the kernel settings of the system. The rules for these paths have no "+
			"effect.", "paths", strings.Join(paths, ", "))
	}
	global, err := config.LoadGlobal()
	if err != nil {
		return nil, err
	}
	p, err := newPlan(profile.Config)
	if err != nil {
		return nil, err
	}
	runtimeDir, err := dirs.Runtime()
	if err != nil {
		return nil, err
	}
	profileDir := findProfileDir(dirs, runtimeDir, profile.Location())
	p.RuntimeDir, p.ProfileDir, p.Location = ipc.Bytes(runtimeDir), ipc.Bytes(profileDir), ipc.Bytes(profile.Location())
	p.CaptureDir, p.CanAsk = ipc.Bytes(options.CaptureDir), options.Ask != nil
	p.Another, p.Root, p.LogLevel = options.Another, root, logging.CurrentLevel()
	p.User = security.User{UID: os.Getuid(), GID: os.Getgid()}
	if p.Owner, err = security.RealUser(); err != nil {
		return nil, err
	}
	if p.Account, err = sandbox.FindAccount(profile.Config.Sandbox); err != nil {
		return nil, err
	}
	p.Homes, p.Hidden = ipc.Bytes(dirs.VirtualUsers()), ipc.Convert[ipc.Bytes](privateDirectories(dirs, p.Owner.UID, p.Account.UID))
	if user := profile.Config.Sandbox.VirtualUser; user != nil && !user.Temporary() {
		if err := dirs.CreateConfig(); err != nil {
			return nil, err
		}
	}
	if profile.Config.Sandbox.Paths != nil { // Otherwise, the sandbox does not contain any directory in which they could be.
		if err := createPrivateDirectories(dirs, p.Account); err != nil {
			slog.Debug("the sandbox cannot hide directories of pallium that do not exist", "error", err)
		}
	}
	if !root {
		p.TrustedFiles = tunnel.TrustedFiles(profile.Config.Network.Chain)
	}
	if p.Quiet = options.Quiet || profile.Config.Run.Quiet; p.Quiet {
		p.LogLevel = max(p.LogLevel, slog.LevelWarn)
	}
	p.Programs = make(map[string]ipc.Bytes)
	for name, path := range global.Programs {
		p.Programs[name] = ipc.Bytes(path)
	}
	programs, err := p.useBundle(ctx, dirs, profile.Config.Network.Chain)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			programs.close()
		}
	}()
	var info information
	s, err := supervisor.Start(ctx, supervisorRole, p, &info, supervisor.Dialog{Ask: options.Ask, Input: options.Input})
	if err != nil {
		return nil, identify(err)
	}
	return &Session{
		directory: profileDir.Session(info.Index), index: info.Index, state: info.State, supervisor: s, programs: programs,
	}, nil
}

// findProfileDir returns the directory for the sessions of the profile at the given location. It does not create the directory.
func findProfileDir(dirs config.Dirs, runtimeDir, location string) ProfileDir {
	return NewProfileDir(runtimeDir, dirs.SharedLocation(location))
}

// privateDirectories returns the directories of pallium that programs in the sandbox must not access. If root starts a session on
// behalf of other users, or if they run the programs, these include theirs.
func privateDirectories(dirs config.Dirs, users ...int) []string {
	directories := dirs.Private()
	for _, uid := range users {
		if other, err := config.DirsOf(uid); err == nil { // Otherwise, the user has no home directory.
			directories = append(directories, other.Private()...)
		}
	}
	slices.Sort(directories)
	return slices.Compact(directories)
}

// createPrivateDirectories creates the private directories of the user who runs the programs, because the sandbox can only hide what
// exists. Otherwise, a program that can change the directory above could create them with programs or profiles for later sessions.
func createPrivateDirectories(dirs config.Dirs, account sandbox.Account) error {
	if account.User != nil {
		var err error
		if dirs, err = config.DirsOf(account.User.UID); err != nil {
			return err
		}
	}
	return account.WithAccess(func() error { return errors.Join(dirs.CreateConfig(), dirs.CreateCache()) })
}

// newPlan returns a plan with the configuration. It returns an error if the supervisor would get a different one.
func newPlan(c config.Config) (plan, error) {
	chain, err := hops.Marshal(c.Network.Chain)
	if err != nil {
		return plan{}, err
	}
	c.Network.Chain = nil
	encoded, err := json.Marshal(c)
	if err != nil {
		return plan{}, err
	}
	var decoded config.Config
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return plan{}, err
	}
	if !reflect.DeepEqual(decoded, c) {
		return plan{}, errors.New("the profile contains text that is not valid UTF-8")
	}
	return plan{Config: c, Chain: chain}, nil
}

// identifiedError is an error from the supervisor that corresponds to one of the variables in this package.
type identifiedError struct {
	error
	original error
}

func (e identifiedError) Unwrap() []error { return []error{e.error, e.original} }

// identify makes errors.Is work for errors from the supervisor, of which only the message arrives.
func identify(err error) error {
	var remote *ipc.Error
	if errors.As(err, &remote) {
		for _, original := range []error{ErrAlreadyRunning, ErrTooManySessions, ErrStopped} {
			if remote.Message == original.Error() {
				return identifiedError{err, original}
			}
		}
	}
	return err
}

// Find returns the running session of a profile with the given index. If there is none, the error is [ErrNotFound].
func Find(ctx context.Context, dirs config.Dirs, location string, index int) (*Session, error) {
	directory, guard, err := find(ctx, dirs, location, index)
	if err != nil {
		return nil, err
	}
	defer guard.Close()
	return open(directory, index)
}

func open(directory Dir, index int) (*Session, error) {
	s, err := directory.readState()
	if err != nil {
		return nil, err
	}
	return &Session{directory: directory, index: index, state: s}, nil
}

// find returns the directory of a running session, whose setup may be incomplete. The files of the session exist at
// least until the caller closes the guard.
func find(ctx context.Context, dirs config.Dirs, location string, index int) (_ Dir, guard *os.File, _ error) {
	runtimeDir, err := dirs.Runtime()
	if err != nil {
		return "", nil, err
	}
	guard, err = lockSessions(ctx, runtimeDir)
	if err != nil {
		return "", nil, err
	}
	directory := findProfileDir(dirs, runtimeDir, location).Session(index)
	running, err := directory.isRunning()
	if err == nil && !running {
		err = notFoundError{index}
	}
	if err != nil {
		guard.Close()
		return "", nil, err
	}
	return directory, guard, nil
}

// Stop ends a session of a profile that any process has started, and waits until nothing is left of it. This also works
// while the session is being set up. If there is no such session, the error is [ErrNotFound].
func Stop(ctx context.Context, dirs config.Dirs, location string, index int) error {
	directory, guard, err := find(ctx, dirs, location, index)
	if err != nil {
		return err
	}
	lock, err := os.Open(directory.path(lockName))
	guard.Close()
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("a former version of pallium has started the session, so it only ends together with its program")
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := netns.Stop(ctx, directory.path(controlName)); err != nil && !errors.Is(err, netns.ErrNotRunning) {
		return err
	}
	ctx, cancel := context.WithTimeoutCause(ctx, endTimeout, errors.New("the session has not ended in time"))
	defer cancel()
	if err := sysutil.LockShared(ctx, lock); err != nil {
		return context.Cause(ctx)
	}
	return nil
}

// Running returns the sorted indexes of all running sessions of a profile.
func Running(ctx context.Context, dirs config.Dirs, location string) ([]int, error) {
	runtimeDir, err := dirs.Runtime()
	if err != nil {
		return nil, err
	}
	return findProfileDir(dirs, runtimeDir, location).Running(ctx)
}

// NamedProfile is a profile in the profile directory of the user. It can be invalid.
type NamedProfile struct {
	// Name selects the profile on the command line.
	Name string
	// Path is the absolute path of the file. If there are several files with this name, it is the one that counts.
	Path string
	// Sessions contains the sorted indexes of the running sessions.
	Sessions []int
}

// Profiles returns all profiles in the profile directory, sorted by name.
func Profiles(ctx context.Context, dirs config.Dirs) ([]NamedProfile, error) {
	names, err := dirs.ProfileNames()
	if err != nil {
		return nil, err
	}
	profiles := make([]NamedProfile, 0, len(names))
	for _, name := range names {
		files, err := dirs.ProfileFiles(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue // Somebody has removed the file in the meantime.
		}
		if err != nil {
			return nil, err
		}
		sessions, err := Running(ctx, dirs, config.FileLocation(files[0]))
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, NamedProfile{Name: name, Path: files[0], Sessions: sessions})
	}
	return profiles, nil
}

// All returns all running sessions of the user, except those that are still being set up.
func All(ctx context.Context, dirs config.Dirs) ([]*Session, error) {
	runtimeDir, err := dirs.Runtime()
	if err != nil {
		return nil, err
	}
	guard, err := lockSessions(ctx, runtimeDir)
	if err != nil {
		return nil, err
	}
	defer guard.Close()
	profiles, err := profileDirs(runtimeDir)
	if err != nil {
		return nil, err
	}
	var sessions []*Session
	for _, profile := range profiles {
		running, _, err := profile.examine()
		if err != nil {
			return nil, err
		}
		for _, index := range running {
			if s, err := open(profile.Session(index), index); err == nil {
				sessions = append(sessions, s)
			} else if err != errBeingSetUp {
				return nil, err
			}
		}
	}
	return sessions, nil
}

// Location returns the location of the profile.
func (s *Session) Location() string { return s.state.Profile }

// Index returns the index among the sessions of the profile.
func (s *Session) Index() int { return s.index }

// PID returns the process ID of the supervisor.
func (s *Session) PID() int { return s.state.PID }

// InitPID returns the process ID of the init process in the namespaces of the last hop. Its end is the end of the
// session.
func (s *Session) InitPID() int { return s.state.Chain[len(s.state.Chain)-1].Netns.PID }

// Hop describes the namespaces of a hop.
type Hop struct {
	// InitPID is the process ID of the init process.
	InitPID int
	// NetworkNamespace is the path of the network namespace.
	NetworkNamespace string
	// EtcDir contains the changes to /etc.
	EtcDir string
}

// Hops returns the hops of the session, including those that pallium has added to the chain of the profile.
func (s *Session) Hops() []Hop {
	hops := make([]Hop, len(s.state.Chain))
	for i, hop := range s.state.Chain {
		hops[i] = Hop{InitPID: hop.Netns.PID, NetworkNamespace: hop.Netns.FD, EtcDir: hop.Netns.Etc}
	}
	return hops
}

// NewProgram returns a program for the namespaces of the hop with the given index, see [Session.StartProgram]. Without
// arguments, it is the shell of the user. It runs in the environment and with the identity of the user. In the last
// namespaces, the sandbox can change both. As root, a program has all privileges in its namespaces, but on the host only if
// the user has them, too. The standard files, the terminal and the umask are those of the template, which
// [netns.RunInForeground] provides.
func (s *Session) NewProgram(hop int, args []string, root bool, template netns.Program) (netns.Program, error) {
	program, directory, shell := template, "", os.Getenv("SHELL")
	program.Args, program.Env = args, os.Environ()
	if !root && !security.IsRoot() {
		program.User = &netns.User{UID: os.Getuid(), GID: os.Getgid()}
	}
	if hop == -1 || hop == len(s.state.Chain)-1 {
		account := s.state.Account
		if root {
			account = account.Root(shell)
			shell = cmp.Or(account.Shell, shell)
		} else if account.User != nil {
			program.User = account.User
		}
		program.Env = account.Environment(program.Env)
		if !root || !account.OwnFiles { // Otherwise, root must not depend on what other programs of the sandbox do.
			program.Env, directory = s.state.Desktop.Environment(program.Env), s.state.Workdir
		}
		if directory == "" {
			// The current directory may not exist in the sandbox, or the user has no access to it.
			directory, program.OptionalDir = account.Home, true
		}
	}
	if len(args) == 0 {
		program.Args = []string{cmp.Or(shell, "sh")}
	}
	if !filepath.IsAbs(directory) {
		current, err := sysutil.WorkingDirectory()
		if err != nil {
			return netns.Program{}, fmt.Errorf("cannot determine the current directory: %w", err)
		}
		directory = filepath.Join(current, directory)
	}
	program.Dir = filepath.Clean(directory)
	return program, nil
}

// StartProgram starts a program in the namespaces of the hop with the given index. Negative indexes count from the end,
// so -1 stands for the last hop, which has the network of the whole chain. The context applies only to the start.
func (s *Session) StartProgram(ctx context.Context, hop int, program netns.Program) (*netns.Process, error) {
	return netns.Join(ctx, s.directory.path(controlName), hop, program)
}

// OpenRoot returns the root directory in the namespaces of the last hop. Use it only with openat2 and RESOLVE_IN_ROOT, and
// only in [Session.WithAccess].
func (s *Session) OpenRoot(ctx context.Context) (*os.File, error) {
	return netns.OpenRoot(ctx, s.directory.path(controlName), -1)
}

// WithAccess calls a function with the access rights of the user who runs the programs in the namespaces of the last hop.
// Otherwise, root would be able to do more with their files than the programs that control these files.
func (s *Session) WithAccess(f func() error) error { return s.state.Account.WithAccess(f) }

// Done returns a channel that is closed when the session has ended for whatever reason. The current process must have
// started the session.
func (s *Session) Done() <-chan struct{} { return s.supervisor.Done() }

// Close ends the session, together with its programs, and waits until nothing is left of it. The current process must
// have started the session. If the session has already ended for another reason, Close returns that, for example
// [ErrStopped].
func (s *Session) Close() error {
	defer s.programs.close()
	return identify(s.supervisor.Stop(endTimeout))
}
