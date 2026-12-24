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

// TestCleanup checks that nothing is left of a session, however it ends.
func TestCleanup(t *testing.T) {
	config := newSessionConfig(t)
	check := newLeakCheck(t, config.Directory)

	t.Run("normal exit", func(t *testing.T) {
		check := check.in(t)
		frontEnd := startFrontEnd(t, config.script(busyScript+"exit 3"), nil)
		if status := frontEnd.wait(); status != 3 {
			t.Errorf("got the status %d, want 3", status)
		}
		check.nothingRemains()
		if out := frontEnd.text(); out != "ready\n" {
			t.Errorf("got the output %q", out)
		}
	})

	// The front end gets the signal while the program is running.
	for _, signal := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(unix.SignalName(signal), func(t *testing.T) {
			check := check.in(t)
			frontEnd := startFrontEnd(t, config.script(busyScript+"exec sleep 1013"), nil)
			frontEnd.waitForText("ready")
			frontEnd.signal(signal)
			if status := frontEnd.wait(); status != 128+int(signal) {
				t.Errorf("got the status %d, want %d", status, 128+int(signal))
			}
			check.nothingRemains()
			if out := frontEnd.text(); out != "ready\n" {
				t.Errorf("got the output %q", out)
			}
		})
	}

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

	t.Run("failure of the program", func(t *testing.T) {
		check := check.in(t)
		frontEndConfig := config.script("")
		frontEndConfig.Program.Args = []string{"/nonexistent"}
		frontEnd := startFrontEnd(t, frontEndConfig, nil)
		if status := frontEnd.wait(); status != 1 {
			t.Errorf("got the status %d, want 1", status)
		}
		check.nothingRemains()
		if out, want := frontEnd.text(), "Error: cannot start /nonexistent: stat /nonexistent: no such file or directory\n"; out != want {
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

	t.Run("SIGINT at any time", func(t *testing.T) {
		check := check.in(t)
		statuses := make(map[int]int)
		for i := range 25 {
			frontEnd := startFrontEnd(t, config.script("exec sleep 1014"), nil)
			time.Sleep(time.Duration(i) * 40 * time.Millisecond)
			frontEnd.signal(syscall.SIGINT)
			status := frontEnd.wait()
			statuses[status]++
			// Before the front end can handle the signal, it ends the process directly, like any other program.
			if status != 128+int(syscall.SIGINT) && status != -int(syscall.SIGINT) {
				t.Errorf("got the status %d after %d steps: %s", status, i, frontEnd.text())
			}
		}
		t.Logf("The front ends have returned these statuses: %v", statuses)
		check.nothingRemains()
	})

	t.Run("programs that start during the end", func(t *testing.T) {
		check := check.in(t)
		for i := range 5 {
			frontEnd := startFrontEnd(t, config.script("echo ready; exec sleep 1019"), nil)
			frontEnd.waitForText("ready")
			join := frontEnd.waitForInfo().join(1)
			var clients sync.WaitGroup
			for range 8 {
				clients.Go(func() {
					for {
						process, err := join(t.Context(), netns.Program{Args: []string{"true"}})
						switch {
						case err == nil:
							process.Wait()
							process.Close()
						case strings.Contains(err.Error(), "the session is not running"):
							return
						case !strings.Contains(err.Error(), "the namespaces do not exist any more"):
							t.Error(err)
							return
						}
					}
				})
			}
			time.Sleep(time.Duration(i) * 30 * time.Millisecond)
			frontEnd.signal(syscall.SIGTERM)
			if status := frontEnd.wait(); status != 128+int(syscall.SIGTERM) {
				t.Errorf("got the status %d, want %d", status, 128+int(syscall.SIGTERM))
			}
			clients.Wait()
			if out := frontEnd.text(); out != "ready\n" {
				t.Errorf("got the output %q", out)
			}
		}
		check.nothingRemains()
	})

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
