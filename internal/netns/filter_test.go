package netns

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/reexec"
)

// TestNamespaceFilter runs the filter in a virtual machine, so that it covers all architectures.
func TestNamespaceFilter(t *testing.T) {
	const (
		permit, kill = uint32(unix.SECCOMP_RET_ALLOW), uint32(unix.SECCOMP_RET_KILL_PROCESS)
		refuse       = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		missing      = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
		thread       = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_THREAD
	)
	for name, architectures := range filteredCalls {
		instructions, err := namespaceFilter(architectures)
		if err != nil {
			t.Fatal(err)
		}
		program, complete := bpf.Disassemble(instructions)
		if !complete {
			t.Fatal("the filter contains unknown instructions")
		}
		machine, err := bpf.NewVM(program)
		if err != nil {
			t.Fatal(err)
		}
		// The kernel uses the byte order of the system, but the virtual machine that of network packets.
		check := func(architecture, number uint32, flags uint64, want uint32) {
			t.Helper()
			data := make([]byte, 64)
			binary.BigEndian.PutUint32(data[0:], number)
			binary.BigEndian.PutUint32(data[4:], architecture)
			binary.BigEndian.PutUint32(data[16:], uint32(flags))
			binary.BigEndian.PutUint32(data[20:], uint32(flags>>32))
			if got, err := machine.Run(data); err != nil || uint32(got) != want {
				t.Errorf("%s: system call %d of the architecture %#x with the flags %#x: got %#x (%v), want %#x",
					name, number, architecture, flags, got, err, want)
			}
		}
		if len(architectures) != 2 {
			t.Errorf("%s: got %d architectures, want 2", name, len(architectures))
		}
		for _, calls := range architectures {
			for number := range uint32(1024) {
				if number != calls.clone && number != calls.clone3 && number != calls.setns && number != calls.unshare {
					check(calls.architecture, number, ^uint64(0), permit)
				}
			}
			for flags, want := range map[uint64]uint32{
				0: permit, uint64(unix.SIGCHLD): permit, thread: permit, unix.CLONE_NEWNET: permit, unix.CLONE_NEWUSER: refuse,
				unix.CLONE_NEWUSER | unix.CLONE_NEWPID | uint64(unix.SIGCHLD): refuse, 1<<32 | unix.CLONE_NEWUSER: refuse,
			} {
				check(calls.architecture, calls.clone, flags, want)
			}
			for flags, want := range map[uint64]uint32{
				0: permit, unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SYSVSEM: permit, unix.CLONE_NEWUSER: refuse,
				unix.CLONE_NEWNET: refuse, unix.CLONE_NEWTIME: refuse, unix.CLONE_FS | unix.CLONE_NEWNS: refuse,
			} {
				check(calls.architecture, calls.unshare, flags, want)
			}
			check(calls.architecture, calls.setns, 0, refuse)
			check(calls.architecture, calls.clone3, 0, missing)
		}
		check(unix.AUDIT_ARCH_S390X, 1, 0, kill)
		check(0, 1, 0, kill)
	}
	// Programs for x32 have the same architecture, but other numbers.
	instructions, _ := namespaceFilter(filteredCalls["amd64"])
	program, _ := bpf.Disassemble(instructions)
	machine, err := bpf.NewVM(program)
	if err != nil {
		t.Fatal(err)
	}
	data := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, x32Bit|callsAMD64.setns), unix.AUDIT_ARCH_X86_64)
	if got, err := machine.Run(data); err != nil || uint32(got) != refuse {
		t.Errorf("x32: got %#x (%v), want %#x", got, err, refuse)
	}
}

func init() {
	// This role shows the results of the system calls that a restricted program must not use.
	reexec.Register("test-namespace-calls", func([]string) int {
		runtime.LockOSThread()
		result := func(number uintptr, args ...uintptr) string {
			args = append(args, 0, 0)
			_, _, errno := unix.RawSyscall(number, args[0], args[1], 0)
			return unix.ErrnoName(errno)
		}
		fmt.Printf("unshare %s, share %q, setns %s, clone %s, clone3 %s\n",
			result(unix.SYS_UNSHARE, unix.CLONE_NEWUSER), result(unix.SYS_UNSHARE, unix.CLONE_FS), result(unix.SYS_SETNS, 0, unix.CLONE_NEWUSER),
			result(unix.SYS_CLONE, unix.CLONE_NEWUSER|uintptr(unix.SIGCHLD)), result(unix.SYS_CLONE3))
		return 0
	})
}

func TestDisableUserNamespaces(t *testing.T) {
	n := startServer(t, "restricted")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{executable}, reexec.Command("test-namespace-calls").Args[1:]...)
	got, status := run(t, n, Program{Args: args})
	if want := "unshare EPERM, share \"\", setns EPERM, clone EPERM, clone3 ENOSYS\n"; got != want || status != 0 {
		t.Errorf("got %q with the status %x, want %q", got, status, want)
	}
	const script = `while read -r name value; do case "$name" in NoNewPrivs:|Seccomp:) echo $value;; esac; done </proc/$$/status`
	if got, _ := run(t, n, Program{Args: []string{"sh", "-c", script}}); got != "1\n2\n" {
		t.Errorf("got the settings %q, want 1 and 2", strings.Fields(got))
	}
}
