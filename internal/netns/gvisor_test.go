package netns

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/reexec"
)

func init() {
	// This takes the place of runsc. It starts the wrapper of a program on the kernel of the host, with the same files as on
	// gVisor, and has the same effects on them.
	reexec.RegisterName(gvisor.Program, func(args []string) int {
		err := becomeWrapper(args)
		fmt.Fprintln(os.Stderr, "cannot start the wrapper:", err)
		return 1
	})
}

func becomeWrapper(args []string) error {
	values := make(map[string][]string)
	for _, arg := range args {
		name, value, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		values[name] = append(values[name], value)
	}
	if len(values["exec"]) != 1 || len(values["process"]) != 1 || len(values["exec-fd"]) != 1 {
		return fmt.Errorf("unexpected arguments: %q", args)
	}
	content, err := os.ReadFile(values["process"][0])
	if err != nil {
		return err
	}
	var process struct {
		Args, Env []string
		Cwd       string
		User      struct {
			UID, GID       int
			AdditionalGIDs []int
		}
	}
	if err := json.Unmarshal(content, &process); err != nil {
		return err
	}
	if process.Cwd != "/" || len(process.Env) != 0 || process.Args[0] != "pallium" {
		return fmt.Errorf("unexpected description of the process: %s", content)
	}
	files := map[int]int{0: 0, 1: 1, 2: 2}
	for _, file := range values["pass-fd"] {
		from, to, _ := strings.Cut(file, ":")
		source, _ := strconv.Atoi(from)
		target, _ := strconv.Atoi(to)
		files[target] = source
	}
	const first = 100 // The files must not replace each other.
	for target, source := range files {
		if err := unix.Dup3(source, first+target, unix.O_CLOEXEC); err != nil {
			return err
		}
		if target < standardFiles { // runsc does this so that gVisor has access to them.
			if err := unix.Fchown(source, os.Getuid(), os.Getgid()); err != nil && err != unix.EPERM && err != unix.EINVAL && err != unix.EROFS {
				return err
			}
		}
		var status unix.Stat_t
		if err := unix.Fstat(source, &status); err != nil {
			return err
		}
		switch kind := status.Mode & unix.S_IFMT; {
		case kind == unix.S_IFSOCK && target != connectionFile:
			return errors.New("gVisor would end the connection of another process")
		case kind == unix.S_IFREG: // gVisor starts at the beginning, and does not change the position on the host.
			flags, err := unix.FcntlInt(uintptr(source), unix.F_GETFL, 0)
			if err != nil {
				return err
			}
			own, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", source), flags&^unix.O_CREAT|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			if err := unix.Dup3(own, first+target, unix.O_CLOEXEC); err != nil {
				return err
			}
		}
	}
	executable, _ := strconv.Atoi(values["exec-fd"][0])
	if err := unix.Dup3(executable, first-1, unix.O_CLOEXEC); err != nil {
		return err
	}
	for target := range files {
		if err := unix.Dup3(first+target, target, 0); err != nil {
			return err
		}
	}
	if user := process.User; user.UID != 0 {
		if err := errors.Join(syscall.Setgroups(user.AdditionalGIDs), syscall.Setgid(user.GID), syscall.Setuid(user.UID)); err != nil {
			return err
		}
	}
	return syscall.Exec("/proc/self/fd/"+strconv.Itoa(first-1), process.Args, process.Env)
}

// useWrappers makes a server start all programs as if gVisor were running.
func useWrappers(s *server) (err error) {
	g := &guestKernel{
		server: s, program: "/proc/self/exe", enter: func() error { return nil }, ready: make(chan struct{}),
		runsc: &runningProgram{done: make(chan struct{})},
	}
	if g.null, err = os.OpenFile(os.DevNull, os.O_RDWR, 0); err != nil {
		return err
	}
	if g.executable, err = os.Open("/proc/self/exe"); err != nil {
		return err
	}
	close(g.ready)
	s.usesGuest = true
	s.guest.Store(g)
	return nil
}

// TestEarlyProgram checks that no program can start before gVisor is ready.
func TestEarlyProgram(t *testing.T) {
	s := new(server) // One from newServer would collect the processes of other tests.
	s.guest.Store(&guestKernel{server: s, ready: make(chan struct{})})
	const want = "gVisor is not ready yet"
	if _, err := s.startOnGuest(programRequest{}, nil); err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %s", err, want)
	}
}

// TestOutputAtEnd checks that others can still read the output of a program when the session ends, but do not have to.
func TestOutputAtEnd(t *testing.T) {
	// The connection has less space, but together with the pipe of the relay, it is enough.
	want := bytes.Repeat([]byte("output"), 100_000/6)
	for name, isRead := range map[string]bool{"read": true, "unread": false} {
		t.Run(name, func(t *testing.T) {
			own, file := newConnection(t, "unix", filepath.Join(t.TempDir(), "socket"))
			if err := unix.SetsockoptInt(int(file.Fd()), unix.SOL_SOCKET, unix.SO_SNDBUF, 8<<10); err != nil {
				t.Fatal(err)
			}
			relay, output, err := newOutputRelay(file)
			if err != nil {
				t.Fatal(err)
			}
			file.Close()
			if _, err := output.Write(want); err != nil {
				t.Fatal(err)
			}
			output.Close()
			s := &server{closing: make(chan struct{})}
			result := make(chan error, 1)
			go func() {
				program := guestProgram{kernel: &guestKernel{server: s}, stdio: &stdio{out: []*outputRelay{relay}}}
				result <- program.finish(nil, nil)
			}()
			select {
			case err := <-result:
				t.Fatalf("got the result %v before the end of the session", err)
			case <-time.After(200 * time.Millisecond):
			}
			start := time.Now()
			close(s.closing)
			if isRead {
				if got, err := io.ReadAll(own); err != nil || !bytes.Equal(got, want) {
					t.Errorf("got %d bytes (%v), want %d, or they are different", len(got), err, len(want))
				}
			}
			select {
			case err := <-result:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Error("it does not end")
			}
			if waited := time.Since(start); !isRead && waited < 500*time.Millisecond {
				t.Errorf("others only had %v to read the output", waited)
			}
		})
	}
}
