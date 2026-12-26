package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/session"
	"github.com/blechschmidt/pallium/internal/terminal"
)

// The options that several commands have in common.

func quietOption(target *bool) option {
	return flag("", "quiet", "Do not output status information.", target)
}

func pidFileOption(target *string) option {
	return text("pid-file", "FILE", "Write the PID of the session to a file.", target)
}

func runCommand() command {
	var quiet, another bool
	var pidFile, name string
	return command{
		name: "run", help: "Run a profile.",
		options: []option{
			quietOption(&quiet),
			flag("", "new-session", "Create a new session if there is one already.", &another),
			pidFileOption(&pidFile),
		},
		arguments:      []argument{profileArgument(&name)},
		handlesSignals: true,
		run: func(p *process) (int, error) {
			profile, err := p.loadProfile(name)
			if err != nil {
				return 0, err
			}
			return p.execute(execution{
				command: profile.Config.Run.Command, hop: lastHop, pidFile: pidFile,
				open: p.startSession(profile, session.Options{Another: another, Quiet: quiet}),
			})
		},
	}
}

func shellCommand() command {
	return programCommand("shell", "Open the default shell inside a running session.", "shell", nil,
		func(p *process, e execution) (int, error) {
			e.command = []string{cmp.Or(os.Getenv("SHELL"), "sh")}
			return p.execute(e)
		})
}

func execCommand() command {
	var arguments []string
	return programCommand("exec", "Execute a command inside a running session.", "command",
		&rest{placeholder: "<command> ...", target: &arguments},
		func(p *process, e execution) (int, error) {
			if len(arguments) == 0 {
				fmt.Fprintln(p.stderr, "Command required.")
				return exitFailure, nil
			}
			e.command = arguments
			return p.execute(e)
		})
}

// programCommand returns a command that runs a program in a session. The object is what the help calls the program.
func programCommand(name, help, object string, rest *rest, run func(*process, execution) (int, error)) command {
	var quiet, oneShot bool
	var profile string
	var index int
	e := execution{hop: lastHop}
	return command{
		name: name, help: help,
		options: []option{
			quietOption(&quiet),
			sessionOption(&index),
			flag("", "one-shot", "Create a new session for this "+object+".", &oneShot),
			flag("r", "root", "Run as root.", &e.root),
			number("", "namespace", "INDEX", "Namespace index. Negative numbers count from the end. The default is -1, the last one.", &e.hop),
			pidFileOption(&e.pidFile),
		},
		arguments: []argument{{
			placeholder: "<config>", target: &profile,
			help: "Profile name or path. A JSON object, or a profile from standard input with the name \"-\", creates a new session.",
		}},
		rest:           rest,
		handlesSignals: true,
		run: func(p *process) (int, error) {
			if rest != nil && len(*rest.target) == 0 {
				return run(p, e) // There is no need for a session.
			}
			var err error
			e.open, err = p.selectSession(profile, index, oneShot, session.Options{Another: true, Quiet: quiet})
			if err != nil {
				return 0, err
			}
			return run(p, e)
		},
	}
}

// opener returns a session, and says whether the current process has started it and therefore has to end it.
type opener func(ctx context.Context) (s *session.Session, started bool, err error)

// startSession returns a function that starts a new session. If there is a terminal, the user can answer questions in it.
func (p *process) startSession(profile *config.Profile, options session.Options) opener {
	if terminal.CanAsk() {
		options.Ask = func(ctx context.Context, question session.Question) (string, error) {
			return terminal.Ask(ctx, question.Text, question.Visible)
		}
	}
	// The input of a background job is for the shell. The kernel would not keep a script from reading it.
	if !terminal.IsTerminal(os.Stdin) || terminal.InForeground(os.Stdin) {
		options.Input = os.Stdin
	}
	return func(ctx context.Context) (*session.Session, bool, error) {
		restoreMode := terminal.KeepMode(os.Stdin)
		s, err := session.Start(ctx, p.dirs, profile, options)
		if err := restoreMode(); err != nil {
			slog.Warn("The terminal can behave in an unusual way.", "error", err)
		}
		if errors.Is(err, session.ErrAlreadyRunning) {
			err = fmt.Errorf("%w (--new-session creates another session)", err)
		}
		return s, true, err
	}
}

// selectSession returns a function that finds the running session of a profile, or that starts a new one if the user
// wants this or if no other process can know the profile.
func (p *process) selectSession(name string, index int, oneShot bool, options session.Options) (opener, error) {
	var profile *config.Profile
	var err error
	switch {
	case name == "-":
		profile, err = p.readProfile()
	case strings.HasPrefix(strings.TrimSpace(name), "{"):
		if profile, err = config.Parse([]byte(name)); err == nil {
			warn(profile)
		}
	case oneShot:
		profile, err = p.loadProfile(name)
	default:
		path, err := p.dirs.ProfilePath(name)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context) (*session.Session, bool, error) {
			s, err := session.Find(ctx, p.dirs, config.FileLocation(path), index)
			return s, false, explainMissing(err, path)
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return p.startSession(profile, options), nil
}

// explainMissing replaces the error for a session that does not exist, if there is not even a profile.
func explainMissing(err error, path string) error {
	if errors.Is(err, session.ErrNotFound) {
		if _, statErr := os.Stat(path); statErr != nil {
			return fmt.Errorf("cannot find the profile: %w", statErr)
		}
	}
	return err
}

// readProfile reads a profile from standard input. As its end has been reached, the program that runs in the session gets
// the terminal of standard output or standard error in its place, if there is one.
func (p *process) readProfile() (*config.Profile, error) {
	defer p.endOnInterrupt()()
	document, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, fmt.Errorf("cannot read the profile: %w", err)
	}
	profile, err := config.Parse(document)
	if err != nil {
		return nil, err
	}
	warn(profile)
	for _, file := range []*os.File{os.Stdout, os.Stderr} {
		if terminal.IsTerminal(file) {
			if err := unix.Dup3(int(file.Fd()), int(os.Stdin.Fd()), 0); err != nil {
				return nil, fmt.Errorf("cannot connect standard input with the terminal: %w", err)
			}
			break
		}
	}
	return profile, nil
}

// lastHop is the index of the namespaces in which the programs of the user run by default.
const lastHop = -1

// execution is a program that runs in the foreground of a session.
type execution struct {
	command []string
	root    bool
	hop     int
	// pidFile is a file for the ID of the init process of the last namespaces. If it is empty, there is none.
	pidFile string
	open    opener
}

// execute runs a program and returns its exit status. It ends the session if it has started it.
func (p *process) execute(e execution) (int, error) {
	var own *session.Session
	status, err := netns.RunInForeground(context.Background(), netns.Program{},
		func(ctx context.Context, foreground netns.Program) (*netns.Process, error) {
			s, started, err := e.open(ctx)
			if err != nil {
				return nil, err
			}
			if started {
				own = s
			}
			if e.pidFile != "" {
				if err := os.WriteFile(e.pidFile, fmt.Appendln(nil, s.InitPID()), 0o666); err != nil {
					return nil, fmt.Errorf("cannot write the PID file: %w", err)
				}
			}
			program, err := s.NewProgram(e.hop, e.command, e.root, foreground)
			if err != nil {
				return nil, err
			}
			process, err := s.StartProgram(ctx, e.hop, program)
			if err == nil && process.Dir != program.Dir {
				slog.Info("The program starts in the root directory, because the usual one does not exist in the sandbox. Set another one "+
					"with the property \"workdir\".", "directory", program.Dir)
			}
			return process, err
		})
	if own != nil {
		// If the session has ended before the program, this is the reason for all other errors.
		if sessionErr := own.Close(); sessionErr != nil {
			err = sessionErr
		}
	}
	switch {
	// A text that contains more tells the user what has gone wrong at the end of the session.
	case err != nil && err.Error() == session.ErrStopped.Error(), err == nil && status.Signaled() && status.Signal() == syscall.SIGINT:
		return p.interrupted(), nil
	case err != nil: // The status may only show that the program has ended together with the session.
		return 0, err
	default:
		return netns.ExitStatus(status), nil
	}
}
