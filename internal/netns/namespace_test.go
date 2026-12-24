package netns

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/reexec"
)

func init() {
	reexec.Register("test-threads", func([]string) int {
		if err := checkThreads(); err != nil {
			fmt.Println(err)
			return 1
		}
		return 0
	})
}

// checkThreads checks that functions never run on the main thread, which would remain.
func checkThreads() error {
	threads := make(map[int]bool)
	for range 200 {
		var thread int
		failure := errors.New("failure")
		if err := onNewThread(func() error { thread = unix.Gettid(); return failure }); err != failure {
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
	// With a single thread for Go code, the function would run on the main thread without the special case.
	for _, threads := range []string{"1", "4"} {
		cmd := reexec.Command("test-threads")
		cmd.Env = append(os.Environ(), "GOMAXPROCS="+threads)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("with %s threads: %s (%v)", threads, out, err)
		}
	}
	var group sync.WaitGroup
	for range 50 {
		group.Go(func() {
			if err := onNewThread(func() error { return nil }); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
}

// TestCreateError checks that nothing is left after an error. The integration tests cover the success.
func TestCreateError(t *testing.T) {
	directory := t.TempDir()
	for _, test := range []struct {
		name   string
		config Config
		want   string
	}{
		{"mount", Config{Mounts: []Mount{{Target: "usr"}}}, "cannot create the namespaces: cannot mount  at usr: the target must be an absolute path"},
		{"file", Config{Files: map[string][]byte{"/usr/x": nil}}, "cannot create the namespaces: cannot replace /usr/x, because it is not in /etc"},
		{"no overlay", Config{Files: map[string][]byte{"/etc/x": nil}},
			"cannot create the namespaces: files in /etc can only be replaced if there is a directory for the changes"},
		{"directory", Config{EtcDir: filepath.Join(directory, "missing")},
			"cannot create the namespaces: mkdir " + directory + "/missing/upper: no such file or directory"},
	} {
		if n, err := Create(t.Context(), test.config); err == nil || err.Error() != test.want {
			t.Errorf("%s: got (%v, %v), want the error %q", test.name, n, err, test.want)
		}
	}
	// This either fails, because the user may not create namespaces, or because of the missing source.
	n, err := Create(t.Context(), Config{
		UserNamespace: true, EtcDir: directory, Mounts: []Mount{{Source: "/nonexistent", Target: "/mnt"}},
	})
	if err == nil || !strings.HasPrefix(err.Error(), "cannot create the namespaces: ") {
		t.Errorf("got (%v, %v), want an error", n, err)
	}
	if !errors.Is(err, fs.ErrPermission) && !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got the error %v", err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) > 0 {
		t.Errorf("the directory still contains %v (%v)", entries, err)
	}
}

// TestInitOutsideOfNamespaces checks that the init process does not start where it could end all other processes.
func TestInitOutsideOfNamespaces(t *testing.T) {
	out, err := reexec.Command(initRole).CombinedOutput()
	if want := "Error: this command is for the internal use of pallium\n"; err == nil || string(out) != want {
		t.Errorf("got %q (%v), want %q", out, err, want)
	}
}
