// Package cli implements the pallium command line interface.
package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/blechschmidt/pallium/internal/security"
)

// exitFailure is the exit status for errors that occur after the arguments have been parsed.
const exitFailure = 1

// Main runs pallium with the given arguments, which do not include the program name, and returns the exit status of
// the process. Diagnostics are written to stderr.
func Main(args []string, stderr io.Writer) int {
	if err := run(args); err != nil {
		fmt.Fprintln(stderr, "Error:", err)
		return exitFailure
	}
	return 0
}

func run(args []string) error {
	setuid, err := security.IsSetuid()
	if err != nil {
		return err
	}
	if setuid {
		return errors.New("pallium must not have the set-user-ID bit, because it would give root privileges to every user")
	}
	// TODO: Implement the commands listed in doc/porting-matrix.md.
	return errors.New("the Go version of pallium does not implement any commands yet")
}
