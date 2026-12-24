package integration

import (
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/test/vm/guard"
)

// TestInterruptedNetwork interrupts the network of the virtual machine for a while, as tests do that route all traffic.
// It shows that such a test can finish although the harness loses its connection.
func TestInterruptedNetwork(t *testing.T) {
	guard.RequireRebootTimer(t)
	if err := connectToBeacon(); err != nil {
		t.Fatalf("the network does not work before the test: %v", err)
	}

	nft := func(command string) {
		t.Helper()
		if out, err := exec.Command("nft", command).CombinedOutput(); err != nil {
			t.Fatalf("nft %s: %v\n%s", command, err, out)
		}
	}
	nft("add table inet pmtest; " +
		"add chain inet pmtest in { type filter hook input priority 0; policy drop; }; " +
		"add chain inet pmtest out { type filter hook output priority 0; policy drop; }")
	t.Log("The network is interrupted")
	err := connectToBeacon()
	// Longer than the harness waits for an answer.
	time.Sleep(40 * time.Second)
	nft("delete table inet pmtest")
	t.Log("The network is restored")
	if err == nil {
		t.Error("the connection still worked while the network was interrupted")
	}
	if err := connectToBeacon(); err != nil {
		t.Errorf("the network does not work after the test: %v", err)
	}
}

// connectToBeacon connects to a port that the harness provides outside of the virtual machine.
func connectToBeacon() error {
	conn, err := thisMachine.connect(netip.MustParseAddrPort(guard.Beacon), 5*time.Second)
	if err != nil {
		return err
	}
	return conn.Close()
}
