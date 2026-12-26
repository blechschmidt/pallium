package netns

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
)

const (
	launchRole = "launch"
	// launchParameters is the number of arguments of this role in front of those of the program: the number of files that the
	// program inherits in addition to the standard files, and its path.
	launchParameters = 2
	// firstExtraFile is the file descriptor of the first of these files. The one after them is for the report.
	firstExtraFile = 3
	// launchFailure is the exit status if the program could not be started. Nobody gets to know it.
	launchFailure = 127
)

func init() {
	reexec.Register(launchRole, func(args []string) int {
		if err := launch(args); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		return launchFailure
	})
}

// launchReport is what the role launch writes before it becomes the program, and again if this fails.
type launchReport struct {
	Error *ipc.Error `json:",omitempty"`
}

// launch turns the current process into a program that cannot create user namespaces.
//
// The init process starts most programs directly. In this case, however, it cannot do so, because the filter for system
// calls would also keep the init process from creating the user namespace of the program.
func launch(args []string) error {
	errUsage := errors.New("this command is for the internal use of pallium")
	if len(args) <= launchParameters {
		return errUsage
	}
	files, err := strconv.Atoi(args[0])
	if err != nil || files < 0 {
		return errUsage
	}
	report := os.NewFile(uintptr(firstExtraFile+files), "report")
	defer report.Close()
	runtime.LockOSThread() // The filter applies to this thread, which has to become the program.
	err = disableUserNamespaces()
	if err == nil {
		for i := range files { // Go and this program close all files by default.
			if _, err := unix.FcntlInt(uintptr(firstExtraFile+i), unix.F_SETFD, 0); err != nil {
				return err
			}
		}
		if err := json.NewEncoder(report).Encode(launchReport{}); err != nil {
			return err
		}
		err = syscall.Exec(args[1], args[launchParameters:], os.Environ())
	}
	return json.NewEncoder(report).Encode(launchReport{Error: ipc.NewError(err)})
}

// launchArguments returns the arguments for a process that turns into the given program.
func launchArguments(files int, path string, args []string) []string {
	return reexec.Command(launchRole, append([]string{strconv.Itoa(files), path}, args...)...).Args
}

// awaitLaunch waits until the process has become the program, and returns the reason if this has failed.
func awaitLaunch(reports io.Reader) error {
	decoder := json.NewDecoder(reports)
	var report launchReport
	switch err := decoder.Decode(&report); {
	case err == io.EOF:
		return errors.New("the process that should have started it has ended")
	case err != nil:
		return err
	case report.Error != nil:
		return report.Error
	}
	switch err := decoder.Decode(&report); {
	case err == io.EOF: // The kernel has closed the file at the start of the program.
		return nil
	case err != nil:
		return err
	default:
		return report.Error.Err()
	}
}
