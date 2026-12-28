package netns

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// systemCalls contains the numbers of the system calls to which the filters apply, for an architecture.
type systemCalls struct {
	architecture                  uint32
	clone, clone3, setns, unshare uint32 // They can create or join a namespace.
	addKey, requestKey, keyctl    uint32 // They give access to the keyrings of the kernel.
}

// Newer system calls have the same numbers on all of these architectures. They are the new mount API, with which a program can
// create or move a mount, and open_tree_attr, which can create a mount namespace. If they seem to be missing, a program falls
// back to the older system calls, which the filter against mount namespaces stops as well.
const (
	openTree, moveMount, fsopen, fsconfig, fsmount, fspick = 428, 429, 430, 431, 432, 433
	openTreeAttributes                                     = 467
)

// mountAPI contains the new system calls for mounts, except open_tree_attr. The filter against mount namespaces makes them seem
// to be missing, see the comment above.
var mountAPI = []uint32{openTree, moveMount, fsopen, fsconfig, fsmount, fspick}

var (
	callsAMD64 = systemCalls{
		architecture: unix.AUDIT_ARCH_X86_64, clone: 56, clone3: 435, setns: 308, unshare: 272, addKey: 248, requestKey: 249, keyctl: 250,
	}
	calls386 = systemCalls{
		architecture: unix.AUDIT_ARCH_I386, clone: 120, clone3: 435, setns: 346, unshare: 310, addKey: 286, requestKey: 287, keyctl: 288,
	}
	callsARM64 = systemCalls{
		architecture: unix.AUDIT_ARCH_AARCH64, clone: 220, clone3: 435, setns: 268, unshare: 97, addKey: 217, requestKey: 218, keyctl: 219,
	}
	callsARM = systemCalls{
		architecture: unix.AUDIT_ARCH_ARM, clone: 120, clone3: 435, setns: 375, unshare: 337, addKey: 309, requestKey: 310, keyctl: 311,
	}
	// callsNative is for all other architectures. It applies to all programs there, so those for another variant of the
	// architecture could have other numbers.
	callsNative = systemCalls{
		clone: unix.SYS_CLONE, clone3: unix.SYS_CLONE3, setns: unix.SYS_SETNS, unshare: unix.SYS_UNSHARE,
		addKey: unix.SYS_ADD_KEY, requestKey: unix.SYS_REQUEST_KEY, keyctl: unix.SYS_KEYCTL,
	}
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
	// ownThread contains all other flags of unshare. They only have an effect on the thread itself.
	ownThread = unix.CLONE_FILES | unix.CLONE_FS | unix.CLONE_SIGHAND | unix.CLONE_SYSVSEM | unix.CLONE_THREAD | unix.CLONE_VM

	permitCall = uint32(unix.SECCOMP_RET_ALLOW)
	refuseCall = uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	// missingCall makes a system call seem to be missing, as in a kernel without this feature. Programs are prepared for this.
	missingCall = uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.ENOSYS)
)

// filterRule contains the instructions that decide about a system call.
type filterRule struct {
	number uint32
	action []bpf.Instruction
}

// CanDisableUserNamespaces says whether there is a filter for the current architecture, see [Restrictions].
func CanDisableUserNamespaces() bool { return filteredCalls[runtime.GOARCH] != nil }

// CanDisableMountNamespaces is like CanDisableUserNamespaces, but for mount namespaces.
func CanDisableMountNamespaces() bool { return mountCalls() != nil }

// mountCalls returns the numbers for the filter against mount namespaces, or nil if there is none for the current architecture.
func mountCalls() []systemCalls {
	switch runtime.GOARCH {
	case "loong64", "ppc64le", "riscv64": // They have the same order of arguments as the others.
		return []systemCalls{callsNative}
	}
	return filteredCalls[runtime.GOARCH]
}

// The actions for a system call.
var (
	refuse = []bpf.Instruction{bpf.RetConstant{Val: refuseCall}}
	// hide is also for clone3, because filters cannot see its arguments, which are in the memory of the program. If this system call
	// seems to be missing, programs use clone instead.
	hide = []bpf.Instruction{bpf.RetConstant{Val: missingCall}}
)

// refuseFlags refuses a system call if its first argument contains one of the flags.
func refuseFlags(flags uint32) []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: offsetFlags, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpBitsNotSet, Val: flags, SkipFalse: 1},
		bpf.RetConstant{Val: permitCall},
		bpf.RetConstant{Val: refuseCall},
	}
}

// namespaceFilter returns a filter for system calls that makes the kernel refuse new user namespaces. In a user namespace, a
// program has access to parts of the kernel that are only meant for root, and that have had many vulnerabilities.
func namespaceFilter(architectures []systemCalls) ([]bpf.RawInstruction, error) {
	return buildFilter(architectures, func(calls systemCalls) []filterRule {
		return []filterRule{
			{calls.clone, refuseFlags(unix.CLONE_NEWUSER)}, {calls.unshare, refuseFlags(newNamespaces)}, {calls.setns, refuse},
			{calls.clone3, hide},
		}
	})
}

// mountNamespaceFilter returns a filter for system calls that makes the kernel refuse new mount namespaces, but no other ones. The
// result of unshare is the same for flags that do not exist yet, because there will be further ones for mount namespaces.
func mountNamespaceFilter(architectures []systemCalls) ([]bpf.RawInstruction, error) {
	return buildFilter(architectures, func(calls systemCalls) []filterRule {
		rules := []filterRule{
			{calls.clone, refuseFlags(unix.CLONE_NEWNS)}, {calls.unshare, refuseFlags(unix.CLONE_NEWNS | ^uint32(newNamespaces|ownThread))},
			{calls.clone3, hide}, {openTreeAttributes, hide},
		}
		for _, number := range mountAPI {
			rules = append(rules, filterRule{number, hide})
		}
		return rules
	})
}

// keyringFilter returns a filter for system calls that makes the keyrings of the kernel seem to be missing.
func keyringFilter(architectures []systemCalls) ([]bpf.RawInstruction, error) {
	return buildFilter(architectures, func(calls systemCalls) []filterRule {
		return []filterRule{{calls.addKey, hide}, {calls.requestKey, hide}, {calls.keyctl, hide}}
	})
}

// buildFilter returns a filter that applies rules to the system calls of each architecture, and permits all others.
func buildFilter(architectures []systemCalls, rules func(systemCalls) []filterRule) ([]bpf.RawInstruction, error) {
	program := []bpf.Instruction{bpf.LoadAbsolute{Off: offsetArchitecture, Size: 4}}
	for _, calls := range architectures {
		block := []bpf.Instruction{bpf.LoadAbsolute{Off: offsetNumber, Size: 4}}
		if calls.architecture == unix.AUDIT_ARCH_X86_64 {
			block = append(block, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: ^uint32(x32Bit)})
		}
		for _, rule := range rules(calls) {
			block = append(block, bpf.JumpIf{Cond: bpf.JumpEqual, Val: rule.number, SkipFalse: uint8(len(rule.action))})
			block = append(block, rule.action...)
		}
		block = append(block, bpf.RetConstant{Val: permitCall})
		if calls.architecture != 0 {
			program = append(program, bpf.JumpIf{Cond: bpf.JumpEqual, Val: calls.architecture, SkipFalse: uint8(len(block))})
		}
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
	filter, err := namespaceFilter(filteredCalls[runtime.GOARCH])
	if err == nil {
		err = applyFilter(filter)
	}
	if err != nil {
		return fmt.Errorf("cannot disable user namespaces: %w", err)
	}
	return nil
}

// disableMountNamespaces keeps the calling thread, and the programs that it starts, from creating mount namespaces. It cannot be
// undone. The thread must be privileged, or not be able to get new privileges.
func disableMountNamespaces() error {
	if !CanDisableMountNamespaces() {
		return fmt.Errorf("it is not possible to disable mount namespaces on the architecture %s", runtime.GOARCH)
	}
	filter, err := mountNamespaceFilter(mountCalls())
	if err == nil {
		err = applyFilter(filter)
	}
	if err != nil {
		return fmt.Errorf("cannot disable mount namespaces: %w", err)
	}
	return nil
}

// disableKeyrings keeps the calling thread, and the programs that it starts, from using the keyrings of the kernel. It cannot
// be undone. The thread must be privileged, or not be able to get new privileges.
//
// The session keyring remains the same, because the kernel needs the keys in it for some file systems, for example if the
// home directory is encrypted.
func disableKeyrings() error {
	architectures := filteredCalls[runtime.GOARCH]
	if architectures == nil {
		architectures = []systemCalls{callsNative}
	}
	filter, err := keyringFilter(architectures)
	if err == nil {
		err = applyFilter(filter)
	}
	if err != nil {
		return fmt.Errorf("cannot disable the keyrings of the kernel: %w", err)
	}
	return nil
}

// applyFilter applies a filter to the calling thread, in addition to those that it already has.
func applyFilter(instructions []bpf.RawInstruction) error {
	filter := make([]unix.SockFilter, len(instructions))
	for i, instruction := range instructions {
		filter[i] = unix.SockFilter{Code: instruction.Op, Jt: instruction.Jt, Jf: instruction.Jf, K: instruction.K}
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0)
	runtime.KeepAlive(filter)
	if errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("%w. The kernel does not support filters for system calls", err)
	}
	return err
}
