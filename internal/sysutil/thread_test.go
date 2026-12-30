package sysutil

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func TestWithAccessOf(t *testing.T) {
	const uid, gid, group = 1234, 1235, 1236
	if os.Getuid() != 0 {
		err := WithAccessOf(uid, gid, nil, func() error { t.Error("the function runs with the wrong identity"); return nil })
		if !errors.Is(err, os.ErrPermission) {
			t.Errorf("got the error %v, want missing permissions", err)
		}
		return
	}
	directory := t.TempDir()
	if err := errors.Join(os.Chmod(filepath.Dir(directory), 0o755), os.Chmod(directory, 0o777)); err != nil {
		t.Fatal(err)
	}
	private, shared, created := directory+"/private", directory+"/shared", directory+"/created"
	if err := errors.Join(
		os.WriteFile(private, nil, 0o600), os.WriteFile(shared, nil, 0o640), os.Chown(shared, 0, group),
		WithAccessOf(uid, gid, []int{group}, func() error {
			if _, err := os.ReadFile(private); !errors.Is(err, os.ErrPermission) {
				t.Errorf("reading a private file of root: got the error %v, want missing permissions", err)
			}
			_, err := os.ReadFile(shared)
			return errors.Join(err, os.WriteFile(created, nil, 0o600))
		}),
	); err != nil {
		t.Fatal(err)
	}
	var info unix.Stat_t
	if err := unix.Stat(created, &info); err != nil || info.Uid != uid || info.Gid != gid {
		t.Errorf("the new file belongs to %d:%d (error: %v), want %d:%d", info.Uid, info.Gid, err, uid, gid)
	}
	for range 20 { // Other threads must not change.
		if _, err := os.ReadFile(private); err != nil {
			t.Error(err)
		}
	}
	failure := errors.New("failure")
	if err := WithAccessOf(uid, gid, nil, func() error { return failure }); err != failure {
		t.Errorf("got the error %v, want that of the function", err)
	}
	if err := WithAccessOf(-1, gid, nil, func() error { return nil }); err == nil {
		t.Error("an invalid ID is no error")
	}
}

func TestAsUser(t *testing.T) {
	const uid, gid, group = 1234, 1235, 1236
	if os.Getuid() != 0 {
		err := AsUser(uid, gid, nil, func() error { t.Error("the function runs with the wrong identity"); return nil })
		if !errors.Is(err, os.ErrPermission) {
			t.Errorf("got the error %v, want missing permissions", err)
		}
		return
	}
	identity := func() (string, error) {
		status, err := os.ReadFile("/proc/thread-self/status")
		if err != nil {
			return "", err
		}
		var lines []string
		for line := range strings.Lines(string(status)) {
			switch name, value, _ := strings.Cut(line, ":"); name {
			case "Uid", "Gid", "Groups", "CapEff", "CapPrm":
				lines = append(lines, name+"="+strings.Join(strings.Fields(value), ","))
			}
		}
		return strings.Join(lines, " "), nil
	}
	const none = "0000000000000000"
	want := "Uid=1234,1234,1234,1234 Gid=1235,1235,1235,1235 Groups=1235,1236 CapPrm=" + none + " CapEff=" + none
	before, err := identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := AsUser(uid, gid, []int{gid, group}, func() error {
		got, err := identity()
		if err == nil && got != want {
			t.Errorf("got the identity %s, want %s", got, want)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 20 { // Other threads must not change.
		if after, err := identity(); err != nil || after != before {
			t.Errorf("the identity has changed from %s to %s (%v)", before, after, err)
		}
	}
	failure := errors.New("failure")
	if err := AsUser(uid, gid, nil, func() error { return failure }); err != failure {
		t.Errorf("got the error %v, want that of the function", err)
	}
	for _, ids := range [][2]int{{-1, gid}, {uid, -1}} {
		if err := AsUser(ids[0], ids[1], nil, func() error { return nil }); err == nil {
			t.Errorf("the invalid IDs %v are no error", ids)
		}
	}
}
