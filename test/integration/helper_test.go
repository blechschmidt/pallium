package integration

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// helperEnv is the environment variable that makes the test binary run a helper function instead of the tests.
const helperEnv = "PALLIUM_TEST_HELPER"

// helpers are functions that run in a process of their own, usually in other namespaces.
var helpers = map[string]func() error{
	"namespaces": checkNamespaces,
}

func runHelper(name string) {
	if err := helpers[name](); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// inNamespaces runs a helper function in new namespaces and returns its output. If the test does not run as root, a new
// user namespace gives the process root privileges in the other namespaces.
func inNamespaces(t *testing.T, helper string, flags uintptr) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/proc/self/exe")
	cmd.Env = append(os.Environ(), helperEnv+"="+helper)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: flags, Pdeathsig: syscall.SIGKILL}
	if flags&syscall.CLONE_NEWUSER != 0 {
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
