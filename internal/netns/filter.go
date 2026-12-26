package netns

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// systemCalls contains the numbers of the system calls that can create or join a user namespace, for an architecture.
type systemCalls struct {
	architecture, clone, clone3, setns, unshare uint32
}

var (
	callsAMD64 = systemCalls{architecture: unix.AUDIT_ARCH_X86_64, clone: 56, clone3: 435, setns: 308, unshare: 272}
	calls386   = systemCalls{architecture: unix.AUDIT_ARCH_I386, clone: 120, clone3: 435, setns: 346, unshare: 310}
	callsARM64 = systemCalls{architecture: unix.AUDIT_ARCH_AARCH64, clone: 220, clone3: 435, setns: 268, unshare: 97}
	callsARM   = systemCalls{architecture: unix.AUDIT_ARCH_ARM, clone: 120, clone3: 435, setns: 375, unshare: 337}
)

// filteredCalls contains the architectures for which there is a filter. The kernel can also run programs of the second one
// in each list. On other architectures, the numbers and the order of the arguments can be different.
var filteredCalls = map[string][]systemCalls{
	"amd64": {callsAMD64, calls386}, "386": {calls386, callsAMD64}, "arm64": {callsARM64, callsARM}, "arm": {callsARM, callsARM64},
}

const (
	// x32Bit marks the system calls of programs for x32, which otherwise look like those of x86-64.
	x32Bit = 0x40000000
	// The offsets of the fields in the structure seccomp_data. The last one is the lower half of the first argument on
	// little-endian systems.
	offsetNumber, offsetArchitecture, offsetFlags = 0, 4, 16

	// newNamespaces contains all flags of unshare that create namespaces.
	newNamespaces = unix.CLONE_NEWCGROUP | unix.CLONE_NEWIPC | unix.CLONE_NEWNET | unix.CLONE_NEWNS | unix.CLONE_NEWPID |
		unix.CLONE_NEWTIME | unix.CLONE_NEWUSER | unix.CLONE_NEWUTS
)

// CanDisableUserNamespaces says whether there is a filter for the current architecture, see [Restrictions].
func CanDisableUserNamespaces() bool { return filteredCalls[runtime.GOARCH] != nil }

// namespaceFilter returns a filter for system calls that makes the kernel refuse new user namespaces. In a user namespace, a
// program has access to parts of the kernel that are only meant for root, and that have had many vulnerabilities.
func namespaceFilter(architectures []systemCalls) ([]bpf.RawInstruction, error) {
	const (
		permit = uint32(unix.SECCOMP_RET_ALLOW)
		refuse = uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
		// Filters cannot see the arguments of clone3, because they are in the memory of the program. If the system call seems to
		// be missing, as in an old kernel, programs use clone instead.
		missing = uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.ENOSYS)
	)
	// ifFlags refuses the current system call if its first argument contains one of the flags.
	ifFlags := func(flags uint32) []bpf.Instruction {
		return []bpf.Instruction{
			bpf.LoadAbsolute{Off: offsetFlags, Size: 4},
			bpf.JumpIf{Cond: bpf.JumpBitsNotSet, Val: flags, SkipFalse: 1},
			bpf.RetConstant{Val: permit},
			bpf.RetConstant{Val: refuse},
		}
	}
	program := []bpf.Instruction{bpf.LoadAbsolute{Off: offsetArchitecture, Size: 4}}
	for _, calls := range architectures {
		block := []bpf.Instruction{bpf.LoadAbsolute{Off: offsetNumber, Size: 4}}
		if calls.architecture == unix.AUDIT_ARCH_X86_64 {
			block = append(block, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: ^uint32(x32Bit)})
		}
		for _, rule := range []struct {
			number uint32
			action []bpf.Instruction
		}{
			{calls.clone, ifFlags(unix.CLONE_NEWUSER)},
			{calls.unshare, ifFlags(newNamespaces)},
			{calls.setns, []bpf.Instruction{bpf.RetConstant{Val: refuse}}},
			{calls.clone3, []bpf.Instruction{bpf.RetConstant{Val: missing}}},
		} {
			block = append(block, bpf.JumpIf{Cond: bpf.JumpEqual, Val: rule.number, SkipFalse: uint8(len(rule.action))})
			block = append(block, rule.action...)
		}
		block = append(block, bpf.RetConstant{Val: permit})
		program = append(program, bpf.JumpIf{Cond: bpf.JumpEqual, Val: calls.architecture, SkipFalse: uint8(len(block))})
		program = append(program, block...)
	}
	// The numbers of any other architecture are unknown, so its programs could evade the filter.
	return bpf.Assemble(append(program, bpf.RetConstant{Val: unix.SECCOMP_RET_KILL_PROCESS}))
}

// disableUserNamespaces keeps the calling thread, and the program that it becomes, from creating or joining namespaces. It
// cannot be undone. The thread must not be able to get new privileges.
func disableUserNamespaces() error {
	if !CanDisableUserNamespaces() {
		return fmt.Errorf("it is not possible to disable user namespaces on the architecture %s", runtime.GOARCH)
	}
	instructions, err := namespaceFilter(filteredCalls[runtime.GOARCH])
	if err != nil {
		return err
	}
	filter := make([]unix.SockFilter, len(instructions))
	for i, instruction := range instructions {
		filter[i] = unix.SockFilter{Code: instruction.Op, Jt: instruction.Jt, Jf: instruction.Jf, K: instruction.K}
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	err = unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0)
	runtime.KeepAlive(filter)
	if errors.Is(err, unix.EINVAL) {
		err = fmt.Errorf("%w. The kernel does not support filters for system calls", err)
	}
	if err != nil {
		return fmt.Errorf("cannot disable user namespaces: %w", err)
	}
	return nil
}
