package integration

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
)

// TestCleanup checks that nothing is left of a session, however it ends. As root, it also compares the network of the
// host.
func TestCleanup(t *testing.T) {
	path := addProfile(t, "cleanup", "{}")
	const noMessage, interrupted = "", "Interrupted.\n"
	run := func(name string, test func(t *testing.T, check *leakCheck)) {
		t.Run(name, func(t *testing.T) {
			if privileged() {
				thisMachine.expectRestored(t) // Its record comes first, because the next line already runs a session.
			}
			test(t, newSessionCheck(t))
		})
	}
	startBusy := func(t *testing.T, end string) *frontEnd {
		t.Helper()
		return startPallium(t, "exec", "--one-shot", "--root", "cleanup", "sh", "-c", busyScript+end)
	}
	expectEnd := func(t *testing.T, f *frontEnd, status int, output string) {
		t.Helper()
		if got := f.wait(); got != status || f.text() != output {
			t.Errorf("got the status %d and the output %q, want %d and %q", got, f.text(), status, output)
		}
	}

	run("normal exit", func(t *testing.T, check *leakCheck) {
		expectEnd(t, startBusy(t, "exit 3"), 3, "ready\n")
		check.nothingRemains()
	})

	// The front end gets the signal while the program is running.
	for signal, message := range map[syscall.Signal]string{syscall.SIGINT: interrupted, syscall.SIGTERM: noMessage, syscall.SIGHUP: noMessage} {
		run(unix.SignalName(signal), func(t *testing.T, check *leakCheck) {
			f := startBusy(t, "exec sleep 1013")
			f.waitForText("ready")
			f.signal(signal)
			expectEnd(t, f, 128+int(signal), "ready\n"+message)
			check.nothingRemains()
		})
	}

	run("failed setup", func(t *testing.T, check *leakCheck) {
		pallium(t, "exec", "{}", "/nonexistent").expect(t, 1, "",
			"Error: cannot start /nonexistent: stat /nonexistent: no such file or directory\n")
		check.nothingRemains()
		if privileged() {
			// This is the last step.
			pallium(t, "exec", `{"network": {"chain": [{"type": "dummy"}, {"type": "dummy"}], "bridge": {"name": "lo"}}}`, "true").expect(t, 1, "",
				`Error: cannot create the bridge: there is already a network interface with the name "lo"`+"\n")
			check.nothingRemains()
		}
	})

	run("SIGINT at any time", func(t *testing.T, check *leakCheck) {
		statuses := make(map[int]int)
		for i := range 25 {
			f := startPallium(t, "exec", "--one-shot", "cleanup", "sleep", "1014")
			time.Sleep(time.Duration(i) * 40 * time.Millisecond)
			f.signal(syscall.SIGINT)
			status := f.wait()
			statuses[status]++
			// Before pallium can handle the signal, it ends the process directly, like any other program.
			if (status != 130 || f.text() != interrupted) && (status != -int(syscall.SIGINT) || f.text() != noMessage) {
				t.Errorf("got the status %d after %d steps: %s", status, i, f.text())
			}
		}
		t.Logf("The front ends have returned these statuses: %v", statuses)
		check.nothingRemains()
	})

	run("programs that start during the end", func(t *testing.T, check *leakCheck) {
		outcomes := make(map[outcome]int)
		for i := range 5 {
			f := startPallium(t, "exec", "--one-shot", "cleanup", "sh", "-c", "echo ready; exec sleep 1019")
			f.waitForText("ready")
			var clients sync.WaitGroup
			results := make(chan outcome, 1000)
			ended := make(chan struct{})
			for range 4 {
				clients.Go(func() {
					for {
						select {
						case <-ended:
							return
						case results <- pallium(t, "exec", "cleanup", "true"):
						}
					}
				})
			}
			time.Sleep(time.Duration(i) * 50 * time.Millisecond)
			f.signal(syscall.SIGTERM)
			expectEnd(t, f, 143, "ready\n")
			close(ended)
			clients.Wait()
			close(results)
			for result := range results {
				outcomes[result]++
			}
		}
		check.nothingRemains()
		for result, count := range outcomes {
			t.Logf("%d times: %+v", count, result)
			switch result {
			case outcome{}, outcome{status: 143}, outcome{status: 137}: // The session ends all programs.
			case outcome{1, "", "Error: there is no running session with the index 0\n"}, outcome{1, "", "Error: cannot join the session: the session is not running\n"},
				outcome{1, "", "Error: the namespaces do not exist any more\n"}, outcome{1, "", "Error: cannot start /usr/bin/true: the namespaces do not exist any more\n"}:
			default:
				t.Errorf("got %+v", result)
			}
		}
	})

	// If a process is killed, it cannot clean up itself. The others or the kernel have to do it.
	run("SIGKILL to the front end", func(t *testing.T, check *leakCheck) {
		f := startBusy(t, "exec sleep 1015")
		f.waitForText("ready")
		f.signal(syscall.SIGKILL)
		f.wait()
		check.nothingRemainsSoon()
	})
	run("SIGKILL to the init process", func(t *testing.T, check *leakCheck) {
		f := startBusy(t, "exec sleep 1016")
		f.waitForText("ready")
		kill(t, stateOf(t, path, 0).Chain[0].Netns.PID, syscall.SIGKILL)
		// It depends on the time whether the front end or the supervisor notices it first.
		if status := f.wait(); status != 1 || f.text() != "ready\nError: the namespaces of hop 0 have ended unexpectedly\n" &&
			f.text() != "ready\nError: the namespaces do not exist any more\n" {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
		check.nothingRemains()
	})
	run("SIGKILL to the init process of another hop", func(t *testing.T, check *leakCheck) {
		path := addProfile(t, "cleanup-hops", `{"network": {"chain": [{"type": "dummy"}, {"type": "dummy"}]}}`)
		f := startPallium(t, "exec", "--one-shot", "cleanup-hops", "sh", "-c", "echo ready; exec sleep 1020")
		f.waitForText("ready")
		// Only the supervisor notices this. The program would continue without a network.
		kill(t, stateOf(t, path, 0).Chain[0].Netns.PID, syscall.SIGKILL)
		expectEnd(t, f, 1, "ready\nError: the namespaces of hop 0 have ended unexpectedly\n")
		check.nothingRemains()
	})
	run("SIGTERM to the supervisor", func(t *testing.T, check *leakCheck) {
		f := startBusy(t, "exec sleep 1017")
		f.waitForText("ready")
		kill(t, stateOf(t, path, 0).PID, syscall.SIGTERM)
		expectEnd(t, f, 130, "ready\n"+interrupted)
		check.nothingRemains()
	})
	run("SIGKILL to the supervisor", func(t *testing.T, check *leakCheck) {
		f := startBusy(t, "exec sleep 1018")
		f.waitForText("ready")
		kill(t, stateOf(t, path, 0).PID, syscall.SIGKILL)
		expectEnd(t, f, 1, "ready\nError: the supervisor has ended unexpectedly: signal: killed\n")
		// Nobody is left who could remove the files. The next session does it, whatever its profile is.
		check.nothingRemainsSoon(files)
		pallium(t, "exec", "{}", "true").expect(t, 0, "", "")
		check.nothingRemains()
	})
}

// busyScript starts everything that could survive the end of a session: processes in the background, in other process
// groups and sessions, some of which ignore signals, a mount and a network interface.
const busyScript = `
	sleep 1010 &
	setsid sleep 1011 &
	setsid sh -c 'trap "" TERM INT HUP QUIT; while true; do sleep 1; done' &
	unshare --net --mount --pid --fork sleep 1012 &
	mount -t tmpfs tmpfs /mnt
	ip link add busy type veth peer name busy2
	echo ready
`

// TestSupervisorCleanup checks what [TestCleanup] cannot do with pallium itself: the stand-in fails or waits after each
// step of the setup, and it has another process on the host.
func TestSupervisorCleanup(t *testing.T) {
	config := newSessionConfig(t)
	check := newLeakCheck(t, config.Directory)

	for _, step := range sessionSteps {
		t.Run("failure after "+step, func(t *testing.T) {
			check := check.in(t)
			config := config
			config.FailAfter = step
			frontEnd := startFrontEnd(t, config.script("echo started"), nil)
			if status := frontEnd.wait(); status != 1 {
				t.Errorf("got the status %d, want 1", status)
			}
			check.nothingRemains()
			if out, want := frontEnd.text(), fmt.Sprintf("Error: the test wants the session to fail after the step %q\n", step); out != want {
				t.Errorf("got the output %q, want %q", out, want)
			}
		})
	}

	t.Run("failure of the init process", func(t *testing.T) {
		check := check.in(t)
		config := config
		config.Sets[1].Mounts = []netns.Mount{{Target: "/mnt", Type: "tmpfs"}, {Source: "/etc", Target: "/mnt/a"}, {Target: "/mnt/b", Type: "nonexistent"}}
		frontEnd := startFrontEnd(t, config.script("echo started"), nil)
		if status := frontEnd.wait(); status != 1 {
			t.Errorf("got the status %d, want 1", status)
		}
		check.nothingRemains()
		if out, want := frontEnd.text(), "Error: cannot create the namespaces: cannot mount nonexistent file system at /mnt/b"; !strings.HasPrefix(out, want) {
			t.Errorf("got the output %q, want %q", out, want)
		}
	})

	for _, step := range sessionSteps {
		t.Run("SIGINT after "+step, func(t *testing.T) {
			check := check.in(t)
			config := config
			config.PauseAfter = step
			frontEnd := startFrontEnd(t, config.script("echo started"), nil)
			frontEnd.whileRunning(func() error {
				_, err := os.Stat(filepath.Join(config.Directory, pausedName))
				return err
			})
			frontEnd.signal(syscall.SIGINT)
			if status := frontEnd.wait(); status != 128+int(syscall.SIGINT) {
				t.Errorf("got the status %d, want %d", status, 128+int(syscall.SIGINT))
			}
			check.nothingRemains()
			if out := frontEnd.text(); out != "" {
				t.Errorf("got the output %q", out)
			}
		})
	}

	// If a process is killed, it cannot clean up itself. The others or the kernel have to do it.
	t.Run("SIGKILL to the front end", func(t *testing.T) {
		check := check.in(t)
		frontEnd := startFrontEnd(t, config.script(busyScript+"exec sleep 1015"), nil)
		frontEnd.waitForText("ready")
		frontEnd.signal(syscall.SIGKILL)
		frontEnd.wait()
		check.nothingRemainsSoon()
	})
	t.Run("SIGKILL to the init process", func(t *testing.T) {
		check := check.in(t)
		frontEnd := startFrontEnd(t, config.script(busyScript+"exec sleep 1016"), nil)
		frontEnd.waitForText("ready")
		kill(t, frontEnd.waitForInfo().Inits[1], syscall.SIGKILL)
		if status := frontEnd.wait(); status != 1 {
			t.Errorf("got the status %d, want 1", status)
		}
		check.nothingRemains()
		if out, want := frontEnd.text(), "ready\nError: the namespaces do not exist any more\n"; !strings.HasPrefix(out, want) {
			t.Errorf("got the output %q, want %q", out, want)
		}
	})
	t.Run("SIGTERM to the supervisor", func(t *testing.T) {
		check := check.in(t)
		frontEnd := startFrontEnd(t, config.script(busyScript+"exec sleep 1017"), nil)
		frontEnd.waitForText("ready")
		kill(t, frontEnd.waitForInfo().Supervisor, syscall.SIGTERM)
		if status := frontEnd.wait(); status != 128+int(syscall.SIGTERM) {
			t.Errorf("got the status %d, want %d", status, 128+int(syscall.SIGTERM))
		}
		check.nothingRemains()
	})
	t.Run("SIGKILL to the supervisor", func(t *testing.T) {
		check := check.in(t)
		config := config
		// The kernel kills the helper itself, but not its children.
		config.Helper = "exec sleep 1000"
		frontEnd := startFrontEnd(t, config.script(busyScript+"exec sleep 1018"), nil)
		frontEnd.waitForText("ready")
		kill(t, frontEnd.waitForInfo().Supervisor, syscall.SIGKILL)
		if status := frontEnd.wait(); status != 1 {
			t.Errorf("got the status %d, want 1", status)
		}
		// Nobody is left who could remove the files.
		check.nothingRemainsSoon(files)
	})
}

// in returns the check for a subtest.
func (c *leakCheck) in(t *testing.T) *leakCheck {
	return &leakCheck{t, c.before, c.directories}
}

func kill(t *testing.T, pid int, signal syscall.Signal) {
	t.Helper()
	if err := syscall.Kill(pid, signal); err != nil && !errors.Is(err, syscall.ESRCH) {
		t.Fatal(err)
	}
}
