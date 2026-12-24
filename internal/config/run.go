package config

import (
	"cmp"
	"encoding/json/jsontext"
	"os"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// fallbackShell is the default command if the variable SHELL is not set.
const fallbackShell = "/usr/bin/sh"

// Run describes the command of a session.
type Run struct {
	// Command is the program with its arguments. The default is the shell in the environment variable SHELL. Use
	// [ShellCommand] for a command line.
	Command []string
	// Quiet hides the messages about the connection and the output of the programs that establish it.
	Quiet bool
}

// ShellCommand returns a command that runs a command line in the shell of the system.
func ShellCommand(line string) []string {
	return []string{"/bin/sh", "-c", line}
}

func readRun(v jsonconf.Value) (Run, error) {
	var run Run
	err := v.Object(jsonconf.Properties{
		"command": jsonconf.Set(&run.Command, jsonconf.Nullable(readCommand)),
		"quiet":   jsonconf.Set(&run.Quiet, jsonconf.Value.Bool),
	})
	if err != nil {
		return run, err
	}
	return run.complete(v.At)
}

// readCommand reads a command. A string runs in a shell, but an array does not.
func readCommand(v jsonconf.Value) ([]string, error) {
	switch v.Kind() {
	case jsontext.KindString:
		line, err := v.Text()
		return ShellCommand(line), err
	case jsontext.KindBeginArray:
		return jsonconf.List(jsonconf.Value.Text)(v)
	default:
		return nil, v.TypeError("a string or an array of strings")
	}
}

func (r Run) complete(at jsonconf.Location) (Run, error) {
	if r.Command == nil {
		r.Command = []string{cmp.Or(os.Getenv("SHELL"), fallbackShell)}
	}
	if len(r.Command) == 0 || r.Command[0] == "" {
		return r, at.Property("command").Errorf("must contain a program")
	}
	return r, nil
}
