// Package cli implements the pallium command line interface.
package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/logging"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/session"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// The exit statuses of pallium itself. The commands that run a program return its status.
const (
	exitFailure     = 1
	exitUsage       = 2
	exitInterrupted = 130 // as in a shell
)

// command is one of the commands of pallium.
type command struct {
	name      string
	help      string
	options   []option
	arguments []argument
	rest      *rest
	// handlesSignals says that the command handles Ctrl+C itself. All others end immediately.
	handlesSignals bool
	// run returns the exit status. If there is an error, it is always exitFailure.
	run func(p *process) (status int, err error)
}

// syntax describes the arguments of the command.
func (c command) syntax() *syntax {
	return &syntax{name: "pallium " + c.name, description: c.help, options: c.options, arguments: c.arguments, rest: c.rest}
}

// process is what all commands need.
type process struct {
	stdout, stderr io.Writer
	dirs           config.Dirs
}

// commands returns all commands. Their arguments are stored in new variables with every call.
func commands() []command {
	return []command{
		runCommand(), shellCommand(), stopCommand(), execCommand(), copyCommand(), moveCommand(), listCommand(), debugCommand(),
		licensesCommand(),
	}
}

// Main runs pallium with the given arguments, which do not include the program name, and returns the exit status of
// the process.
func Main(args []string, stdout, stderr io.Writer) int {
	status, err := (&process{stdout: stdout, stderr: stderr}).main(args)
	if err == nil {
		return status
	}
	if help, ok := errors.AsType[*helpRequest](err); ok {
		fmt.Fprint(stdout, help.syntax.help())
		return 0
	}
	if _, ok := errors.AsType[*usageError](err); ok {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	printError(stderr, err)
	return exitFailure
}

// printError tells the user about an error. It can contain text from elsewhere, such as the name of a file in a sandbox.
func printError(stderr io.Writer, err error) {
	fmt.Fprintln(stderr, "Error:", sysutil.Printable(err.Error()))
}

func (p *process) main(args []string) (int, error) {
	setuid, err := security.IsSetuid()
	if err != nil {
		return 0, err
	}
	if setuid {
		return 0, errors.New("pallium must not have the set-user-ID bit, because it would give root privileges to every user")
	}
	selected, level, err := parseCommandLine(args)
	if err != nil {
		return 0, err
	}
	if selected == nil {
		fmt.Fprint(p.stdout, mainSyntax(nil, nil, nil).help())
		return exitFailure, nil
	}
	logging.SetUp(level)
	if p.dirs, err = config.FindDirs(); err != nil {
		return 0, err
	}
	if !selected.handlesSignals {
		defer p.endOnInterrupt()()
	}
	return selected.run(p)
}

// mainSyntax describes the arguments of pallium in front of those of a command.
func mainSyntax(level, selected *string, remaining *[]string) *syntax {
	var choices []choice
	for _, c := range commands() {
		choices = append(choices, choice{c.name, c.help})
	}
	return &syntax{
		name: "pallium", description: "Network and Security Sandbox.",
		options: []option{{
			long: "loglevel", value: "LEVEL", choices: logging.LevelNames(), help: "Level of logging. The default is INFO.",
			set: func(value string) error { *level = value; return nil },
		}},
		arguments: []argument{{
			placeholder: "<command>", help: "\"pallium <command> --help\" explains the arguments of a command.", choices: choices,
			optional: true, target: selected,
		}},
		rest: &rest{placeholder: "...", raw: true, target: remaining},
	}
}

// parseCommandLine returns the selected command, whose arguments have been stored, or nil if there is none.
func parseCommandLine(args []string) (*command, slog.Level, error) {
	levelName, name := "INFO", ""
	var arguments []string
	if err := mainSyntax(&levelName, &name, &arguments).parse(args); err != nil {
		return nil, 0, err
	}
	level, _ := logging.ParseLevel(levelName)
	for _, c := range commands() {
		if c.name == name {
			return &c, level, c.syntax().parse(arguments)
		}
	}
	return nil, level, nil
}

// endOnInterrupt makes Ctrl+C end the process immediately, until the returned function is called.
func (p *process) endOnInterrupt() (stop func()) {
	if signal.Ignored(syscall.SIGINT) {
		return func() {}
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT)
	stopped := make(chan struct{})
	go func() {
		select {
		case <-signals:
			os.Exit(p.interrupted())
		case <-stopped:
		}
	}()
	return func() {
		signal.Stop(signals)
		close(stopped)
	}
}

// interrupted tells the user that something has not been completed because of Ctrl+C or a similar event.
func (p *process) interrupted() int {
	fmt.Fprintln(p.stderr, "Interrupted.")
	return exitInterrupted
}

// profileArgument is the argument that selects a profile.
func profileArgument(target *string) argument {
	return argument{placeholder: "<config>", help: "Profile name or path.", target: target}
}

// sessionOption selects one of the sessions of a profile.
func sessionOption(target *int) option {
	return number("s", "session", "INDEX", "The session index starting at 0.", target)
}

// loadProfile reads the profile with the given name or path. It tells the user about files with the same name that have no effect,
// unless the user does not want to get such information.
func (p *process) loadProfile(nameOrPath string, quiet bool) (*config.Profile, error) {
	files, err := p.dirs.ProfileFiles(nameOrPath)
	if err != nil {
		return nil, err
	}
	profile, err := config.Load(files[0])
	if err != nil {
		return nil, err
	}
	if ignored := files[1:]; len(ignored) > 0 && !quiet && !profile.Config.Run.Quiet {
		slog.Info("There are several files for this profile, but only one has an effect.", "used", files[0], "ignored", strings.Join(ignored, ", "))
	}
	return profile, nil
}

// explainMissing replaces the error for a session that does not exist, if there is not even a profile.
func (p *process) explainMissing(err error, nameOrPath string) error {
	if !errors.Is(err, session.ErrNotFound) {
		return err
	}
	files, missing := p.dirs.ProfileFiles(nameOrPath)
	if missing != nil {
		return missing
	}
	if _, missing := os.Stat(files[0]); missing != nil {
		return fmt.Errorf("cannot find the profile: %w", missing)
	}
	return err
}
