// Package cli implements the pallium command line interface.
package cli

import (
	"fmt"
	"io"
)

// exitFailure is the exit status for errors that occur after the arguments have been parsed.
const exitFailure = 1

// Main runs pallium with the given arguments, which do not include the program name, and returns the exit status of
// the process. Diagnostics are written to stderr.
func Main(args []string, stderr io.Writer) int {
	// TODO: Implement the commands listed in doc/porting-matrix.md.
	fmt.Fprintln(stderr, "Error: The Go version of pallium does not implement any commands yet.")
	return exitFailure
}
