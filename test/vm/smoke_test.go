package vm

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/test/vm/guard"
	"github.com/blechschmidt/pallium/test/vm/reboottimer"
)

var runMachines = flag.Bool("vm", false, "run the tests that start virtual machines")

// requireMachines skips a test unless virtual machines were requested, because they take several minutes.
func requireMachines(t *testing.T) {
	t.Helper()
	if !*runMachines {
		t.Skip("this test starts virtual machines, enable it with -vm")
	}
	// The default of "go test" is ten minutes, which is too short without hardware virtualization.
	if deadline, ok := t.Deadline(); ok && time.Until(deadline) < 30*time.Minute {
		t.Fatal("this test can take longer than the time limit, change it with -timeout=1h")
	}
}

// TestSmoke checks the virtual machines and the reboot timer, on which the integration tests rely.
func TestSmoke(t *testing.T) {
	requireMachines(t)
	h, err := NewHarness(t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	image, err := h.Image(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	payload := t.TempDir()
	if err := h.buildPayload(t.Context(), "../..", payload); err != nil {
		t.Fatal(err)
	}

	// These integration tests check that namespaces and TUN devices work, as root and as an unprivileged user, and that the
	// reboot timer survives an interruption of the network.
	t.Run("shards", func(t *testing.T) {
		t.Parallel()
		h := &Harness{cacheDir: h.cacheDir, logf: t.Logf, patience: h.patience}
		shards := []Shard{
			{Name: "environment-root", Group: "smoke", Tests: "^TestEnvironment$", User: "root"},
			{Name: "environment-user", Group: "smoke", Tests: "^TestEnvironment$", User: TestUser},
			{Name: "reboot-timer", Group: "smoke", Tests: "^TestInterruptedNetwork$", User: "root", RebootTimer: true},
		}
		for i := range shards {
			if err := shards[i].Validate(); err != nil {
				t.Fatal(err)
			}
		}
		results, err := h.Run(t.Context(), shards, RunOptions{Repository: "../..", LogDir: t.TempDir(), Output: testOutput{t}})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range results {
			if r.Status != Passed || r.Skipped > 0 {
				t.Errorf("%s: %s, %d tests skipped: %s", r.Shard, r.Status, r.Skipped, r.Message)
			}
		}
	})

	// The integration tests must not depend on other computers. QEMU treats a connection to one of its own addresses like one to the
	// internet, but passes it on to this computer, so the test does not need a server elsewhere.
	t.Run("network", func(t *testing.T) {
		t.Parallel()
		servers := startEchoServers(t)
		for _, test := range []struct {
			name     string
			internet bool
			want     string
		}{
			{"isolated", false, "no answer"},
			{"with internet", true, "echo"},
		} {
			t.Run(test.name, func(t *testing.T) {
				t.Parallel()
				m := startSmokeMachine(t, h, image, payload, test.internet)
				for _, server := range servers {
					if got := m.mustRun("python3 -c " + quote(echoScript) + " " + server); got != test.want {
						t.Errorf("%s: %q, want %q", server, got, test.want)
					}
				}
			})
		}
	})

	t.Run("timer is cancelled after success", func(t *testing.T) {
		t.Parallel()
		m := startSmokeMachine(t, h, image, payload, false)
		const after = 30 * time.Second
		m.expect(after, Passed, "echo The test succeeds")
		m.expectTimer("inactive")

		// The timer must not fire later either.
		time.Sleep(after + 10*time.Second)
		if current := m.bootID(); current != m.boot {
			t.Error("the virtual machine was restarted although the timer was cancelled")
		}
		m.t.Log("The virtual machine was not restarted")

		// If the test fails, but the network works, the timer is cancelled as well.
		m.expect(after, Failed, "echo The test fails; exit 1")
		m.expectTimer("inactive")
	})

	t.Run("tests are refused without a timer", func(t *testing.T) {
		t.Parallel()
		m := startSmokeMachine(t, h, image, payload, false)
		// Another timer with the same name exists already.
		m.mustRun("systemd-run --quiet --unit=" + reboottimer.Unit + " --on-active=1h true")
		m.expect(time.Minute, Broken, "touch /run/test-was-run")
		m.expectTimer("active")
		m.mustRun("systemctl stop " + reboottimer.Unit + ".timer")
		refused := fmt.Sprintf("; test $? -eq %d", reboottimer.ExitRefused)
		const refusedByTests = "; test $? -eq 1"
		// Only root can arm the timer.
		m.mustRun("runuser -u " + TestUser + " -- with-reboot-timer -check=tcp://" + guard.Beacon +
			" touch /tmp/test-was-run" + refused)
		// The connection does not work before the test.
		m.mustRun("with-reboot-timer -check-timeout=1s -check=tcp://" + guard.Beacon + " -check=tcp://127.0.0.1:1" +
			" touch /run/test-was-run" + refused)
		m.expectTimer("inactive")
		m.mustRun("! ls /run/test-was-run /tmp/test-was-run")
		m.t.Log("The test was not run")

		// The tests do not run on any other system, unless a variable allows it and the timer is armed.
		const tests = "integration.test -test.v -test.run=^TestEnvironment$/^tun 2>&1"
		const allow = guard.AllowHostEnv + "=1 "
		m.expectElsewhere(tests, "Skipping all tests", "no tests to run")
		m.expectElsewhere(allow+tests+refusedByTests, "Refusing to run the tests", "no reboot timer is armed")
		m.expectElsewhere(allow+"with-reboot-timer -check=tcp://"+guard.Beacon+" "+tests, "The reboot timer is armed",
			"--- PASS: TestEnvironment/tun_device", "The reboot timer is cancelled")
	})

	t.Run("timer restores a broken network", func(t *testing.T) {
		t.Parallel()
		m := startSmokeMachine(t, h, image, payload, false)
		m.expect(45*time.Second, Rebooted, `echo "Breaking the network"
			ip link set dev "$(ip -json route get 10.0.2.2 | jq -r '.[0].dev')" down`)
		m.expectRestored()
		m.expectOutput("The connection is lost: tcp://"+guard.Beacon, "The reboot timer stays armed")
	})

	t.Run("timer ends a test that hangs", func(t *testing.T) {
		t.Parallel()
		m := startSmokeMachine(t, h, image, payload, false)
		m.expect(20*time.Second, Rebooted, "echo The test hangs; sleep infinity")
		m.expectRestored()
		m.expectOutput("The test hangs", "The reboot timer has fired")

		// The timer does not depend on the process that has armed it.
		m.expect(20*time.Second, Failed, "echo The test kills with-reboot-timer; kill -KILL $PPID")
		m.expectTimer("active")
		m.expectRestored()
	})
}

// echoScript sends a message to a server and writes the answer. Its arguments are the protocol, the address and the port.
const echoScript = `
import socket, sys
protocol, address, port = sys.argv[1:]
family = socket.AF_INET6 if ":" in address else socket.AF_INET
with socket.socket(family, {"tcp": socket.SOCK_STREAM, "udp": socket.SOCK_DGRAM}[protocol]) as s:
    s.settimeout(15)
    try:
        s.connect((address, int(port)))
        s.send(b"echo")
        print(s.recv(100).decode())
    except OSError:
        print("no answer")`

// startEchoServers starts servers on the loopback interface of this computer. It returns the arguments with which echoScript finds
// them from a virtual machine.
func startEchoServers(t *testing.T) []string {
	t.Helper()
	var servers []string
	// These are the addresses of this computer in the network of QEMU.
	for local, address := range map[string]string{"127.0.0.1": "10.0.2.2", "::1": "fec0::2"} {
		listener, err := net.Listen("tcp", net.JoinHostPort(local, "0"))
		if err != nil && local == "::1" {
			t.Logf("This computer has no IPv6: %v", err)
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					io.Copy(conn, conn)
				}()
			}
		}()
		packets, err := net.ListenPacket("udp", net.JoinHostPort(local, "0"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { packets.Close() })
		go func() {
			buffer := make([]byte, 100)
			for {
				n, sender, err := packets.ReadFrom(buffer)
				if err != nil {
					return
				}
				packets.WriteTo(buffer[:n], sender)
			}
		}()
		servers = append(servers,
			fmt.Sprintf("tcp %s %d", address, listener.Addr().(*net.TCPAddr).Port),
			fmt.Sprintf("udp %s %d", address, packets.LocalAddr().(*net.UDPAddr).Port))
	}
	return servers
}

// smokeMachine is a virtual machine for a part of TestSmoke.
type smokeMachine struct {
	*machine
	t       *testing.T
	payload string
	boot    string // ID of the last known boot
}

func startSmokeMachine(t *testing.T, h *Harness, image *Image, payload string, internet bool) *smokeMachine {
	t.Helper()
	a, err := chooseAccelerator()
	if a == "" {
		t.Fatal(err)
	}
	name := strings.ReplaceAll(filepath.Base(t.Name()), "_", "-")
	h = &Harness{cacheDir: h.cacheDir, logf: t.Logf, patience: h.patience}
	m, err := h.startTestMachine(t.Context(), image, a, machineOptions{
		name: name, cpus: defaultCPUs, memory: defaultMemory, internet: internet, logDir: t.TempDir(), timeout: 30 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.close(); err != nil {
			t.Error(err)
		}
	})
	s := &smokeMachine{machine: m, t: t, payload: payload}
	s.boot = s.bootID()
	return s
}

func (m *smokeMachine) bootID() string {
	m.t.Helper()
	id, err := m.waitForGuest(m.t.Context(), "")
	if err != nil {
		m.t.Fatal(err)
	}
	return id
}

// mustRun runs a command in the guest, which must succeed.
func (m *smokeMachine) mustRun(command string) string {
	m.t.Helper()
	out, err := m.output(m.t.Context(), command)
	if err != nil {
		m.t.Fatal(err)
	}
	return out
}

// expect runs a script in place of the tests, under the reboot timer, and checks the status.
func (m *smokeMachine) expect(after time.Duration, want Status, script string) {
	m.t.Helper()
	shard := Shard{Name: m.options.name, User: "root", RebootTimer: true, program: []string{"sh", "-c", script}}
	timeouts := shardTimeouts{timer: after, service: 10 * time.Minute}
	ctx, cancel := context.WithTimeout(m.t.Context(), 10*time.Minute)
	defer cancel()
	got := m.runTests(ctx, m.payload, shard, timeouts, &lineWriter{w: testOutput{m.t}})
	m.t.Logf("Status: %s %s", got.Status, got.Message)
	if got.Status != want {
		m.t.Fatalf("status = %s, want %s", got.Status, want)
	}
}

func (m *smokeMachine) expectTimer(want string) {
	m.t.Helper()
	got := m.mustRun("systemctl is-active " + reboottimer.Unit + ".timer || true")
	if got != want {
		m.t.Fatalf("the reboot timer is %s, want %s", got, want)
	}
	m.t.Logf("The reboot timer is %s", got)
}

// expectElsewhere runs a command that cannot recognize the test virtual machine, and checks its output.
func (m *smokeMachine) expectElsewhere(command string, want ...string) {
	m.t.Helper()
	hide := "mount --bind /dev/null /sys/class/dmi/id/product_name && "
	output := m.mustRun("unshare --mount sh -c " + quote(hide+"{ "+command+"; }"))
	m.t.Logf("%s\n%s", command, output)
	for _, s := range want {
		if !strings.Contains(output, s) {
			m.t.Errorf("%q is missing in the output", s)
		}
	}
}

// expectRestored checks that the reboot timer restarts the guest, and that its network then works again.
func (m *smokeMachine) expectRestored() {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(m.t.Context(), 10*time.Minute)
	defer cancel()
	current, err := m.waitForGuest(ctx, m.boot)
	if err != nil {
		m.t.Fatalf("the virtual machine was not restarted: %v", err)
	}
	m.boot = current
	m.t.Log("The virtual machine was restarted")
	m.t.Logf("Log of the reboot timer:\n%s", m.mustRun("journalctl --boot=-1 --unit="+reboottimer.Unit+".service "+
		"--unit="+reboottimer.Unit+".timer --output=short-monotonic"))
	m.mustRun("with-reboot-timer -check=tcp://" + guard.Beacon + " true")
	m.t.Log("The network works again")
	m.expectTimer("inactive")
}

// expectOutput checks the output of the last script.
func (m *smokeMachine) expectOutput(want ...string) {
	m.t.Helper()
	// The connection was lost, so only the file in the guest is complete.
	output := m.mustRun("cat /var/log/pallium-test/output.log")
	m.t.Logf("Complete output:\n%s", output)
	for _, s := range want {
		if !strings.Contains(output, s) {
			m.t.Errorf("%q is missing in the output", s)
		}
	}
}

// testOutput writes to the log of a test.
type testOutput struct{ t *testing.T }

func (o testOutput) Write(p []byte) (int, error) {
	o.t.Logf("%s", strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// startEmptyMachine starts QEMU without an operating system.
func startEmptyMachine(ctx context.Context, h *Harness, logDir string, timeout time.Duration) (*machine, error) {
	q, err := h.findQEMU(ctx)
	if err != nil {
		return nil, err
	}
	slot, err := h.acquireSlot(ctx, "empty", newReservation(tcg, 1, 64))
	if err != nil {
		return nil, err
	}
	disk := filepath.Join(slot.dir, "disk.qcow2")
	if err := q.runImg(ctx, "create", "-q", "-f", "qcow2", disk, "1M"); err != nil {
		return nil, err
	}
	return h.startMachine(ctx, &Image{}, slot, machineOptions{
		name: "empty", disk: disk, cpus: 1, memory: 64, logDir: logDir, timeout: timeout,
	})
}

// QEMU must end after its time limit, even if the harness does nothing.
func TestHardTimeout(t *testing.T) {
	requireMachines(t)
	h, err := NewHarness(t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	m, err := startEmptyMachine(t.Context(), h, t.TempDir(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	select {
	case <-m.stopped:
	case <-time.After(30 * time.Second):
		t.Fatal("QEMU still runs after its time limit")
	}
	if err := m.exitError(); !strings.Contains(err.Error(), "time limit of 3s") {
		t.Errorf("error = %v, want the reason", err)
	}
}

// QEMU must also end if the harness is killed and cannot clean up.
func TestKilledHarness(t *testing.T) {
	requireMachines(t)
	const env = "PALLIUM_VM_TEST_LOG_DIR"
	if logDir := os.Getenv(env); logDir != "" {
		h, err := NewHarness(t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		m, err := startEmptyMachine(t.Context(), h, logDir, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("PID %d\n", m.slot.reservation.PID)
		select {} // until the parent process kills this one
	}

	cmd := exec.Command("/proc/self/exe", "-test.run=^TestKilledHarness$", "-vm")
	cmd.Env = append(os.Environ(), env+"="+t.TempDir())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	pid := 0
	for scanner := bufio.NewScanner(stdout); pid == 0 && scanner.Scan(); {
		if s, ok := strings.CutPrefix(scanner.Text(), "PID "); ok {
			if pid, err = strconv.Atoi(s); err != nil {
				t.Fatal(err)
			}
		}
	}
	if name, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); !strings.HasPrefix(string(name), "qemu-system") {
		t.Fatalf("process %d is %q instead of QEMU", pid, name)
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("QEMU still runs after the harness was killed")
	syscall.Kill(pid, syscall.SIGKILL)
}
