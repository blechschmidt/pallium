package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	commandRole = "command"
	// commandParameters is the number of arguments of this role in front of those of the program.
	commandParameters = 3
	// commandFailure is the exit status if the program could not run. env, nohup and other tools use the same one.
	commandFailure = 125
)

func init() {
	reexec.Register(commandRole, runCommand)
}

// Command returns a command for a program in the session, whose arguments are those of [Session.NewProgram] and
// [Session.StartProgram].
//
// It starts the current program again, which passes on input, output and signals, and which ends with the same status as
// the program, or with 128 plus the number of the signal that has ended it. If the program cannot run, the status is 125,
// and standard error contains the reason. The program ends if the context is cancelled.
func (s *Session) Command(ctx context.Context, hop int, root bool, args []string) *exec.Cmd {
	parameters := []string{string(s.directory), strconv.Itoa(hop), strconv.FormatBool(root)}
	return reexec.CommandContext(ctx, commandRole, append(parameters, args...)...)
}

// runCommand is the main function of the process that [Session.Command] starts.
func runCommand(args []string) int {
	status, err := runInSession(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", sysutil.Printable(err.Error()))
		return commandFailure
	}
	return netns.ExitStatus(status)
}

func runInSession(args []string) (syscall.WaitStatus, error) {
	if len(args) <= commandParameters {
		return 0, errors.New("this command is for the internal use of pallium")
	}
	hop, err := strconv.Atoi(args[1])
	if err != nil {
		return 0, err
	}
	root, err := strconv.ParseBool(args[2])
	if err != nil {
		return 0, err
	}
	directory := Dir(args[0])
	session := &Session{directory: directory}
	if session.state, err = directory.readState(); errors.Is(err, errBeingSetUp) {
		// The state has disappeared, because this process would not exist before the setup is complete.
		return 0, fmt.Errorf("cannot join the session: %w", netns.ErrNotRunning)
	} else if err != nil {
		return 0, err
	}
	return netns.RunInForeground(context.Background(), netns.Program{},
		func(ctx context.Context, foreground netns.Program) (*netns.Process, error) {
			program, err := session.NewProgram(hop, args[commandParameters:], root, foreground)
			if err != nil {
				return nil, err
			}
			return session.StartProgram(ctx, hop, program)
		})
}
