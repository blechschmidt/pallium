package netns

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/reexec"
)

func init() {
	// This takes the place of runsc. It starts the wrapper of a program on the kernel of the host, with the same files as on
	// gVisor.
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
	// The files must not replace each other.
	const first = 100
	for _, file := range values["pass-fd"] {
		from, to, _ := strings.Cut(file, ":")
		source, _ := strconv.Atoi(from)
		target, _ := strconv.Atoi(to)
		if err := unix.Dup3(source, first+target, unix.O_CLOEXEC); err != nil {
			return err
		}
		unix.Seek(source, 0, io.SeekStart) // gVisor ignores the position. This fails for pipes, for example.
	}
	executable, _ := strconv.Atoi(values["exec-fd"][0])
	if err := unix.Dup3(executable, first-1, unix.O_CLOEXEC); err != nil {
		return err
	}
	for i := range len(values["pass-fd"]) {
		if err := unix.Dup3(first+i, i, 0); err != nil {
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
