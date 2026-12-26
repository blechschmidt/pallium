package sysutil

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// threadsVariable is an environment variable for a process that runs only checkThreads.
const threadsVariable = "PALLIUM_TEST_THREADS"

// checkThreads checks that functions never run on the main thread, which would remain.
func checkThreads() error {
	threads := make(map[int]bool)
	for range 200 {
		var thread int
		failure := errors.New("failure")
		if err := OnNewThread(func() error { thread = unix.Gettid(); return failure }); err != failure {
			return fmt.Errorf("got the error %v, want that of the function", err)
		}
		if thread == unix.Getpid() {
			return errors.New("the function runs on the main thread")
		}
		threads[thread] = true
	}
	for i := 0; ; i++ {
		remaining := 0
		for thread := range threads {
			if _, err := os.Stat(fmt.Sprintf("/proc/self/task/%d", thread)); err == nil {
				remaining++
			}
		}
		if remaining == 0 {
			return nil
		}
		if i == 200 {
			return fmt.Errorf("%d of %d threads remain", remaining, len(threads))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOnNewThread(t *testing.T) {
	if os.Getenv(threadsVariable) != "" {
		if err := checkThreads(); err != nil {
			t.Error(err)
		}
		return
	}
	// With a single thread for Go code, the function would run on the main thread without the special case.
	for _, threads := range []string{"1", "4"} {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestOnNewThread$")
		cmd.Env = append(os.Environ(), "GOMAXPROCS="+threads, threadsVariable+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("with %s threads: %s (%v)", threads, out, err)
		}
	}
	var group sync.WaitGroup
	for range 50 {
		group.Go(func() {
			if err := OnNewThread(func() error { return nil }); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
}
