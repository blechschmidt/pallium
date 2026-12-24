package vm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// QEMUEnv is the environment variable with the path of qemu-system-x86_64. qemu-img must be in the same directory.
	QEMUEnv = "PALLIUM_VM_QEMU"
	// AccelEnv is the environment variable that selects the accelerator: kvm, tcg (software emulation) or auto.
	AccelEnv = "PALLIUM_VM_ACCEL"
)

// qemu is an installation of QEMU.
type qemu struct {
	system string   // path of qemu-system-x86_64
	img    string   // path of qemu-img
	env    []string // additional environment variables
	args   []string // additional arguments of qemu-system-x86_64
}

// findQEMU returns the QEMU of the system, or installs one in the cache directory.
func (h *Harness) findQEMU(ctx context.Context) (*qemu, error) {
	if system := os.Getenv(QEMUEnv); system != "" {
		q := &qemu{system: system, img: filepath.Join(filepath.Dir(system), "qemu-img")}
		return q, errors.Join(isExecutable(q.system), isExecutable(q.img))
	}
	system, systemErr := exec.LookPath("qemu-system-x86_64")
	img, imgErr := exec.LookPath("qemu-img")
	if systemErr == nil && imgErr == nil {
		return &qemu{system: system, img: img}, nil
	}
	return h.installQEMU(ctx)
}

func isExecutable(path string) error {
	_, err := exec.LookPath(path)
	return err
}

// command returns a command that runs a program of QEMU.
func (q *qemu) command(ctx context.Context, program string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = append(os.Environ(), q.env...)
	return cmd
}

// version returns the version of QEMU, and thereby checks that it can be started.
func (q *qemu) version(ctx context.Context) (string, error) {
	out, err := q.command(ctx, q.system, "--version").Output()
	if err != nil {
		return "", commandError(err)
	}
	first, _, _ := strings.Cut(string(out), "\n")
	return strings.TrimPrefix(first, "QEMU emulator version "), nil
}

// runImg runs qemu-img.
func (q *qemu) runImg(ctx context.Context, args ...string) error {
	if _, err := q.command(ctx, q.img, args...).Output(); err != nil {
		return fmt.Errorf("qemu-img %s: %w", args[0], commandError(err))
	}
	return nil
}

// commandError adds the error output of a program to the error of its execution.
func commandError(err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) > 0 {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
	}
	return err
}

// An accelerator executes the code of the virtual machine.
type accelerator string

const (
	kvm accelerator = "kvm" // hardware virtualization
	tcg accelerator = "tcg" // software emulation
)

// chooseAccelerator returns kvm if the system supports it. The error explains why it does not, and is nil if tcg was
// requested.
func chooseAccelerator() (accelerator, error) {
	switch a := os.Getenv(AccelEnv); a {
	case "", "auto":
		if err := checkKVM("/dev/kvm"); err != nil {
			return tcg, err
		}
		return kvm, nil
	case string(kvm), string(tcg):
		return accelerator(a), nil
	default:
		return "", fmt.Errorf("%s=%s: want kvm, tcg or auto", AccelEnv, a)
	}
}

// ioctl requests of /dev/kvm, from linux/kvm.h.
const (
	kvmGetAPIVersion = 0xae00
	kvmCreateVM      = 0xae01
	kvmAPIVersion    = 12
)

// checkKVM returns an error if virtual machines cannot use KVM. The existence of the device is not sufficient: the user
// may lack the permission to open it, or the system may itself be a virtual machine without nested virtualization.
func checkKVM(device string) error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("an amd64 system cannot be virtualized on %s", runtime.GOARCH)
	}
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	version, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), kvmGetAPIVersion, 0)
	if errno != 0 {
		return fmt.Errorf("%s: get the version: %w", device, errno)
	}
	if version != kvmAPIVersion {
		return fmt.Errorf("%s: unsupported version %d", device, version)
	}
	vm, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), kvmCreateVM, 0)
	if errno != 0 {
		return fmt.Errorf("%s: create a virtual machine: %w", device, errno)
	}
	return unix.Close(int(vm))
}

// args returns the arguments that select the accelerator and a CPU model.
func (a accelerator) args() []string {
	if a == kvm {
		return []string{"-accel", "kvm", "-cpu", "host"}
	}
	return []string{
		// Each virtual CPU gets its own thread. The translated code would otherwise take up to 1 GiB for each machine.
		"-accel", fmt.Sprintf("tcg,thread=multi,tb-size=%d", translationBuffer>>20),
		// All features that QEMU can emulate, except for five-level page tables, which make each memory access slower.
		"-cpu", "max,la57=off",
	}
}
