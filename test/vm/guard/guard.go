// Package guard keeps the integration tests away from systems that they could disconnect or damage.
//
// The tests create network interfaces, change routes and firewall rules, and some route all traffic of the system. They
// are meant to run in the virtual machines of package vm.
package guard

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/test/vm/reboottimer"
)

// ProductName is the product name in the firmware tables (SMBIOS) of the test virtual machines. It identifies them
// reliably, because no other system has this name, and a file could be copied to one.
const ProductName = "pallium-test-vm"

// Beacon is an address outside of the virtual machine that accepts TCP connections, even if the machine has no access to
// the internet. If it cannot be reached, the network of the machine does not work.
const Beacon = "10.0.2.100:7"

// AllowHostEnv is the environment variable that allows the tests to run outside of the test virtual machines.
const AllowHostEnv = "PALLIUM_TEST_ALLOW_HOST"

// errWrongSystem means that the tests are not supposed to run on this system.
var errWrongSystem = errors.New("the integration tests can disconnect or damage this system, so they only run in a " +
	"virtual machine. Start one with: go run ./test/vm/cmd/vmtest run")

// environment describes the system on which the tests are about to run.
type environment struct {
	inVM      bool
	allowHost bool
	// timer returns an error if no reboot timer is armed.
	timer func() error
}

// check returns an error if the tests must not run in the environment.
func (e environment) check() error {
	switch {
	case e.inVM:
		return nil
	case !e.allowHost:
		return errWrongSystem
	}
	if err := e.timer(); err != nil {
		return fmt.Errorf("%s allows the integration tests to run on this system, but only under with-reboot-timer: %w",
			AllowHostEnv, err)
	}
	return nil
}

// Main replaces the call of m.Run in the function TestMain of a package with integration tests.
//
// Outside of a test virtual machine, it runs no tests, so that "go test ./..." works everywhere. If the environment
// variable PALLIUM_TEST_ALLOW_HOST is set, it runs them, but only while a reboot timer is armed.
func Main(m *testing.M) {
	flag.Parse()
	allowHost, _ := strconv.ParseBool(os.Getenv(AllowHostEnv))
	err := environment{inVM: InVM(), allowHost: allowHost, timer: timerArmed}.check()
	if errors.Is(err, errWrongSystem) {
		fmt.Fprintf(os.Stderr, "Skipping all tests: %v\n", err)
		// The result of "go test" then contains "[no tests to run]".
		err = flag.Set("test.skip", ".")
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Refusing to run the tests: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// InVM reports whether the program runs in a test virtual machine.
func InVM() bool {
	name, err := os.ReadFile("/sys/class/dmi/id/product_name")
	return err == nil && strings.TrimSpace(string(name)) == ProductName
}

// RequireRebootTimer ends a test that routes all traffic of the system, unless a reboot timer is armed. This applies
// everywhere: in a virtual machine, a lost connection would also mean that the results are lost.
func RequireRebootTimer(t testing.TB) {
	t.Helper()
	remaining, err := reboottimer.Remaining(t.Context())
	if err != nil {
		t.Fatalf("This test can disconnect the system, so it only runs under with-reboot-timer: %v", err)
	}
	t.Logf("The reboot timer restarts the system in %v unless this test succeeds.", remaining.Round(time.Second))
}

// RequireVM ends a test that changes the system permanently, unless it runs in a test virtual machine. A restart would not
// remove these changes.
func RequireVM(t testing.TB) {
	t.Helper()
	if !InVM() {
		t.Fatal("This test changes the installed programs, so it only runs in a virtual machine of the harness.")
	}
}

func timerArmed() error {
	_, err := reboottimer.Remaining(context.Background())
	return err
}
