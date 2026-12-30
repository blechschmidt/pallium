package netns

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/reexec"
)

const (
	permitted, killed = uint32(unix.SECCOMP_RET_ALLOW), uint32(unix.SECCOMP_RET_KILL_PROCESS)
	refused           = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	missing           = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
)

// filterMachine runs a filter in a virtual machine, so that the tests cover all architectures.
type filterMachine struct {
	name    string
	machine *bpf.VM
}

func newFilterMachine(
	t *testing.T, name string, build func([]systemCalls) ([]bpf.RawInstruction, error), architectures []systemCalls,
) filterMachine {
	t.Helper()
	instructions, err := build(architectures)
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
	return filterMachine{name, machine}
}

func (m filterMachine) check(t *testing.T, architecture, number uint32, flags uint64, want uint32) {
	t.Helper()
	// The kernel uses the byte order of the system, but the virtual machine that of network packets.
	data := make([]byte, 64)
	binary.BigEndian.PutUint32(data[0:], number)
	binary.BigEndian.PutUint32(data[4:], architecture)
	binary.BigEndian.PutUint32(data[16:], uint32(flags))
	binary.BigEndian.PutUint32(data[20:], uint32(flags>>32))
	if got, err := m.machine.Run(data); err != nil || uint32(got) != want {
		t.Errorf("%s: system call %d of the architecture %#x with the flags %#x: got %#x (%v), want %#x",
			m.name, number, architecture, flags, got, err, want)
	}
}

func TestNamespaceFilter(t *testing.T) {
	const thread = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_THREAD
	for name, architectures := range filteredCalls {
		m := newFilterMachine(t, name, namespaceFilter, architectures)
		if len(architectures) != 2 {
			t.Errorf("%s: got %d architectures, want 2", name, len(architectures))
		}
		for _, calls := range architectures {
			for number := range uint32(1024) {
				if number != calls.clone && number != calls.clone3 && number != calls.setns && number != calls.unshare {
					m.check(t, calls.architecture, number, ^uint64(0), permitted)
				}
			}
			for flags, want := range map[uint64]uint32{
				0: permitted, uint64(unix.SIGCHLD): permitted, thread: permitted, unix.CLONE_NEWNET: permitted, unix.CLONE_NEWUSER: refused,
				unix.CLONE_NEWUSER | unix.CLONE_NEWPID | uint64(unix.SIGCHLD): refused, 1<<32 | unix.CLONE_NEWUSER: refused,
			} {
				m.check(t, calls.architecture, calls.clone, flags, want)
			}
			for flags, want := range map[uint64]uint32{
				0: permitted, unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SYSVSEM: permitted, unix.CLONE_NEWUSER: refused,
				unix.CLONE_NEWNET: refused, unix.CLONE_NEWTIME: refused, unix.CLONE_FS | unix.CLONE_NEWNS: refused,
			} {
				m.check(t, calls.architecture, calls.unshare, flags, want)
			}
			m.check(t, calls.architecture, calls.setns, 0, refused)
			m.check(t, calls.architecture, calls.clone3, 0, missing)
		}
		m.check(t, unix.AUDIT_ARCH_S390X, 1, 0, killed)
		m.check(t, 0, 1, 0, killed)
	}
	// Programs for x32 have the same architecture, but other numbers.
	newFilterMachine(t, "x32", namespaceFilter, filteredCalls["amd64"]).check(t, unix.AUDIT_ARCH_X86_64, x32Bit|callsAMD64.setns, 0, refused)
}

func TestMountNamespaceFilter(t *testing.T) {
	const newest = 1 << 20 // The flag of unshare for an empty mount namespace. Older kernels do not know it.
	architectures := maps.Clone(filteredCalls)
	architectures["native"] = []systemCalls{callsNative}
	for name, architectures := range architectures {
		m := newFilterMachine(t, name, mountNamespaceFilter, architectures)
		for _, calls := range architectures {
			for number := range uint32(1024) {
				switch {
				case number == calls.clone, number == calls.unshare:
				case number == calls.clone3, number == openTreeAttributes, slices.Contains(mountAPI, number):
					m.check(t, calls.architecture, number, 0, missing)
				default:
					m.check(t, calls.architecture, number, ^uint64(0), permitted)
				}
			}
			// This is what the sandboxes of browsers need.
			const others = unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWIPC
			for flags, want := range map[uint64]uint32{
				0: permitted, others: permitted, others | uint64(unix.SIGCHLD): permitted, unix.CLONE_PARENT_SETTID | unix.CLONE_VM | unix.CLONE_THREAD: permitted,
				unix.CLONE_NEWNS: refused, others | unix.CLONE_NEWNS | uint64(unix.SIGCHLD): refused, 1<<32 | unix.CLONE_NEWNS: refused,
			} {
				m.check(t, calls.architecture, calls.clone, flags, want)
			}
			for flags, want := range map[uint64]uint32{
				0: permitted, others: permitted, unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SYSVSEM: permitted, unix.CLONE_NEWTIME: permitted,
				unix.CLONE_NEWNS: refused, unix.CLONE_NEWUSER | unix.CLONE_NEWNS: refused, newest: refused, unix.CLONE_NEWUSER | newest: refused,
			} {
				m.check(t, calls.architecture, calls.unshare, flags, want)
			}
		}
		if name != "native" {
			m.check(t, unix.AUDIT_ARCH_S390X, 1, 0, killed)
		}
	}
	newFilterMachine(t, "x32", mountNamespaceFilter, filteredCalls["amd64"]).check(t, unix.AUDIT_ARCH_X86_64, x32Bit|callsAMD64.unshare, unix.CLONE_NEWNS, refused)
}

func TestKeyringFilter(t *testing.T) {
	for name, architectures := range filteredCalls {
		m := newFilterMachine(t, name, keyringFilter, architectures)
		for _, calls := range architectures {
			for number := range uint32(1024) {
				want := permitted
				if number == calls.addKey || number == calls.requestKey || number == calls.keyctl {
					want = missing
				}
				m.check(t, calls.architecture, number, ^uint64(0), want)
			}
		}
		m.check(t, unix.AUDIT_ARCH_S390X, 1, 0, killed)
	}
	newFilterMachine(t, "x32", keyringFilter, filteredCalls["amd64"]).check(t, unix.AUDIT_ARCH_X86_64, x32Bit|callsAMD64.keyctl, 0, missing)
	// On other architectures, there is no difference between the programs.
	m := newFilterMachine(t, "native", keyringFilter, []systemCalls{callsNative})
	for number, want := range map[uint32]uint32{
		unix.SYS_KEYCTL: missing, unix.SYS_ADD_KEY: missing, unix.SYS_REQUEST_KEY: missing, unix.SYS_READ: permitted, unix.SYS_CLONE: permitted,
	} {
		m.check(t, unix.AUDIT_ARCH_RISCV64, number, 0, want)
	}
}

// TestSystemCalls compares the numbers with those of the current architecture.
func TestSystemCalls(t *testing.T) {
	architectures := filteredCalls[runtime.GOARCH]
	if architectures == nil {
		t.Skip("there are no numbers for this architecture")
	}
	got := architectures[0]
	want := systemCalls{
		architecture: got.architecture, clone: unix.SYS_CLONE, clone3: unix.SYS_CLONE3, setns: unix.SYS_SETNS, unshare: unix.SYS_UNSHARE,
		addKey: unix.SYS_ADD_KEY, requestKey: unix.SYS_REQUEST_KEY, keyctl: unix.SYS_KEYCTL,
	}
	if got != want {
		t.Errorf("got the numbers %+v, want %+v", got, want)
	}
	if got, want := [...]int{openTree, fsmount, openTreeAttributes}, [...]int{unix.SYS_OPEN_TREE, unix.SYS_FSMOUNT, unix.SYS_OPEN_TREE_ATTR}; got != want {
		t.Errorf("got the numbers %v, want %v", got, want)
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
	reexec.Register("test-mount-calls", func([]string) int {
		runtime.LockOSThread()
		var results []any
		for _, call := range [][2]uintptr{
			{unix.SYS_UNSHARE, unix.CLONE_NEWNS}, {unix.SYS_UNSHARE, unix.CLONE_NEWUSER | unix.CLONE_NEWNS}, {unix.SYS_UNSHARE, unix.CLONE_FS},
			{unix.SYS_CLONE, unix.CLONE_NEWNS | uintptr(unix.SIGCHLD)}, {unix.SYS_CLONE3}, {unix.SYS_OPEN_TREE}, {unix.SYS_FSMOUNT}, {unix.SYS_OPEN_TREE_ATTR},
		} {
			_, _, errno := unix.RawSyscall(call[0], call[1], 0, 0)
			results = append(results, cmp.Or(unix.ErrnoName(errno), "permitted"))
		}
		fmt.Println(results...)
		return 0
	})
	reexec.Register("test-keyring-calls", func([]string) int {
		join, search := unix.KEYCTL_JOIN_SESSION_KEYRING, unix.KEYCTL_GET_KEYRING_ID
		_, _, joined := unix.RawSyscall(unix.SYS_KEYCTL, uintptr(join), 0, 0)
		_, _, searched := unix.RawSyscall(unix.SYS_KEYCTL, uintptr(search), ^uintptr(0), 1)
		_, _, added := unix.RawSyscall(unix.SYS_ADD_KEY, 0, 0, 0)
		_, _, requested := unix.RawSyscall(unix.SYS_REQUEST_KEY, 0, 0, 0)
		fmt.Println(unix.ErrnoName(joined), unix.ErrnoName(searched), unix.ErrnoName(added), unix.ErrnoName(requested))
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

func TestDisableMountNamespaces(t *testing.T) {
	n := startServer(t, "without mount namespaces")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{executable}, reexec.Command("test-mount-calls").Args[1:]...)
	if got, status := run(t, n, Program{Args: args}); got != "EPERM EPERM permitted EPERM ENOSYS ENOSYS ENOSYS ENOSYS\n" || status != 0 {
		t.Errorf("got %q with the status %x", got, status)
	}
	const script = `while read -r name value; do case "$name" in NoNewPrivs:|Seccomp:) echo $value;; esac; done </proc/$$/status`
	if got, _ := run(t, n, Program{Args: []string{"sh", "-c", script}}); got != "1\n2\n" {
		t.Errorf("got the settings %q, want 1 and 2", strings.Fields(got))
	}
}

func TestDisableKeyrings(t *testing.T) {
	n := startServer(t, "without keyrings")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{executable}, reexec.Command("test-keyring-calls").Args[1:]...)
	if got, status := run(t, n, Program{Args: args}); got != "ENOSYS ENOSYS ENOSYS ENOSYS\n" || status != 0 {
		t.Errorf("got %q with the status %x, want ENOSYS four times", got, status)
	}
}
