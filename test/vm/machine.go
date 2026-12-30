package vm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/test/vm/guard"
)

const (
	// macAddress is the same for all machines, because each one has its own virtual network.
	macAddress = "52:54:00:12:34:56"

	// translationBuffer is the size of the code cache of the software emulation in bytes.
	translationBuffer = 512 * mib
	// qemuOverhead is the memory in bytes that QEMU needs for itself.
	qemuOverhead = 256 * mib
)

// machineOptions describe a virtual machine.
type machineOptions struct {
	name     string
	disk     string // qcow2 image, which is modified
	cpus     int
	memory   int           // MiB
	internet bool          // whether the guest can reach the host and the internet
	logDir   string        // existing directory for console.log and qemu.log
	timeout  time.Duration // QEMU is stopped after this time, whatever happens
	serial   string        // serial number in the firmware tables, from which cloud-init reads its configuration
	seed     string        // directory with that configuration, which the guest sees as a second disk
}

// machine is a running virtual machine.
type machine struct {
	h       *Harness
	options machineOptions
	image   *Image
	slot    *slot
	qmp     *qmpClient
	port    int // TCP port on 127.0.0.1 that leads to the SSH server of the guest

	mu     sync.Mutex
	client *ssh.Client // current SSH connection, or nil

	lastReset time.Time // when QEMU reported a restart of the guest

	process *os.Process   // timeout, the parent process of QEMU
	stopped chan struct{} // closed when QEMU has ended
	exit    error         // result of the process, valid when stopped is closed
}

// startMachine starts QEMU. It does not wait until the guest has booted.
func (h *Harness) startMachine(ctx context.Context, image *Image, slot *slot, options machineOptions) (*machine, error) {
	q, err := h.findQEMU(ctx)
	if err != nil {
		return nil, err
	}
	accelerator, _ := chooseAccelerator() // Image has reported the reason if KVM is not available
	log, err := os.Create(filepath.Join(options.logDir, "qemu.log"))
	if err != nil {
		return nil, err
	}
	defer log.Close()

	// QEMU inherits one end of a socket pair for its control connection. No other process can use it.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socketpair: %w", err)
	}
	ours, theirs := os.NewFile(uintptr(fds[0]), "qmp"), os.NewFile(uintptr(fds[1]), "qmp")
	defer ours.Close()
	defer theirs.Close()
	conn, err := net.FileConn(ours)
	if err != nil {
		return nil, err
	}

	// timeout is a separate process, so it also stops QEMU if the harness hangs or was killed. The machines must not
	// slow down other processes of the system either.
	args := append([]string{"-n", "10", "timeout", "--kill-after=10", strconv.Itoa(int(options.timeout.Seconds())), q.system},
		q.args...)
	args = append(args, qemuArgs(accelerator, options)...)
	cmd := exec.Command("nice", args...)
	cmd.Env = append(os.Environ(), q.env...)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.ExtraFiles = []*os.File{theirs} // file descriptor 3
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,            // Ctrl+C must not stop QEMU before the logs are collected
		Pdeathsig: syscall.SIGTERM, // timeout forwards this to QEMU
	}
	m := &machine{h: h, options: options, image: image, slot: slot, stopped: make(chan struct{})}
	if err := m.startProcess(cmd); err != nil {
		conn.Close()
		return nil, err
	}

	theirs.Close() // otherwise, the end of QEMU would not close the connection
	startCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if m.qmp, err = newQMPClient(startCtx, conn, m.logEvent); err == nil {
		m.port, err = m.forwardedPort(startCtx)
	}
	if err != nil {
		m.kill()
		conn.Close()
		messages, _ := os.ReadFile(log.Name())
		return nil, fmt.Errorf("start QEMU: %w\n%s", err, strings.TrimSpace(string(messages)))
	}
	r := slot.reservation
	r.PID = childProcess(m.process.Pid)
	if err := slot.update(r); err != nil {
		return nil, errors.Join(err, m.stop())
	}
	return m, nil
}

// startProcess starts QEMU and watches it.
func (m *machine) startProcess(cmd *exec.Cmd) error {
	started := make(chan error)
	go func() {
		// The kernel sends the parent death signal when the thread ends that has started the process.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		m.process = cmd.Process
		started <- err
		if err == nil {
			m.exit = cmd.Wait()
			close(m.stopped)
		}
	}()
	return <-started
}

// qemuArgs returns the arguments for a machine.
func qemuArgs(a accelerator, o machineOptions) []string {
	nic := fmt.Sprintf("user,model=virtio-net-pci,mac=%s,hostfwd=tcp:127.0.0.1:0-:22,guestfwd=tcp:%s-chardev:beacon",
		macAddress, guard.Beacon)
	if !o.internet {
		// QEMU would still announce itself as an IPv6 router.
		nic += ",restrict=on,ipv6=off"
	}
	smbios := "type=1,manufacturer=pallium,product=" + guard.ProductName
	if o.serial != "" {
		smbios += ",serial=" + escapeOption(o.serial)
	}
	args := []string{
		"-name", escapeOption(o.name),
		"-no-user-config", "-nodefaults",
		"-display", "none",
		"-machine", "q35",
		"-smp", strconv.Itoa(o.cpus),
		"-m", strconv.Itoa(o.memory),
		// QEMU does not need these system calls. The filter limits the damage if a guest breaks out of QEMU.
		"-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
		// The disk does not outlive the machine, so nothing has to be flushed.
		"-drive", "file=" + escapeOption(o.disk) + ",format=qcow2,if=none,id=disk,cache=unsafe,discard=unmap",
		"-device", "virtio-blk-pci,drive=disk,bootindex=0",
		"-chardev", "null,id=beacon",
		"-nic", nic,
		"-device", "virtio-rng-pci",
		"-chardev", "file,id=console,path=" + escapeOption(filepath.Join(o.logDir, "console.log")),
		"-serial", "chardev:console",
		"-chardev", "socket,id=qmp,fd=3",
		"-mon", "chardev=qmp,mode=control",
		"-smbios", smbios,
	}
	if o.seed != "" {
		args = append(args,
			// cloud-init finds the disk by the name of its file system.
			"-blockdev", "driver=vvfat,node-name=seed,label=cidata,read-only=on,dir="+escapeOption(o.seed),
			"-device", "virtio-blk-pci,drive=seed",
			// The boot loader of openSUSE hangs without a graphics card.
			"-device", "VGA")
	}
	return append(args, a.args()...)
}

// escapeOption escapes a value in an option of QEMU that consists of several parts.
func escapeOption(s string) string { return strings.ReplaceAll(s, ",", ",,") }

// logEvent reports events that explain why a test was interrupted.
func (m *machine) logEvent(name string) {
	switch name {
	case "RESET":
		// Linux tries several methods in a row, so a single restart can cause several events.
		if time.Since(m.lastReset) > 5*time.Second {
			m.logf("The virtual machine restarts.")
		}
		m.lastReset = time.Now()
	case "SHUTDOWN":
		m.logf("The virtual machine shuts down.")
	}
}

func (m *machine) logf(format string, args ...any) {
	m.h.logf("[%s] "+format, append([]any{m.options.name}, args...)...)
}

var hostForward = regexp.MustCompile(`(?m)^\s*TCP\[HOST_FORWARD\]\s+\d+\s+127\.0\.0\.1\s+(\d+)\s+\S+\s+22\s`)

// forwardedPort returns the port that QEMU has chosen for the SSH connection.
func (m *machine) forwardedPort(ctx context.Context) (int, error) {
	output, err := m.qmp.monitor(ctx, "info usernet")
	if err != nil {
		return 0, err
	}
	match := hostForward.FindStringSubmatch(output)
	if match == nil {
		return 0, fmt.Errorf("no forwarded port in the output of QEMU:\n%s", output)
	}
	return strconv.Atoi(match[1])
}

// childProcess returns the only child of a process, which is QEMU in the case of timeout, or else the process itself.
func childProcess(pid int) int {
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	if fields := strings.Fields(string(data)); len(fields) == 1 {
		if child, err := strconv.Atoi(fields[0]); err == nil {
			return child
		}
	}
	return pid
}

// stop ends the machine immediately. The guest does not shut down first, because its disk is not needed any more.
func (m *machine) stop() error {
	m.mu.Lock()
	if m.client != nil {
		m.client.Close()
	}
	m.mu.Unlock()
	defer func() {
		m.qmp.conn.Close()
		<-m.qmp.closed
	}()
	select {
	case <-m.stopped:
		return nil
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := m.qmp.execute(ctx, "quit", nil); err != nil && !errors.Is(err, errQEMUEnded) {
		m.logf("QEMU does not react, killing it: %v", err)
		return m.kill()
	}
	select {
	case <-m.stopped:
		return nil
	case <-ctx.Done():
		m.logf("QEMU does not end, killing it.")
		return m.kill()
	}
}

// kill ends QEMU and its parent process.
func (m *machine) kill() error {
	err := syscall.Kill(-m.process.Pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		err = nil // they have already ended
	}
	<-m.stopped
	return err
}

// exitError explains why QEMU has ended.
func (m *machine) exitError() error {
	var exit *exec.ExitError
	if errors.As(m.exit, &exit) && exit.ExitCode() == 124 {
		return fmt.Errorf("the virtual machine was stopped, because its time limit of %v was exceeded", m.options.timeout)
	}
	if m.exit != nil {
		return fmt.Errorf("%w: %w, see %s", errQEMUEnded, m.exit, filepath.Join(m.options.logDir, "qemu.log"))
	}
	return errQEMUEnded
}
