package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A Machine is a computer of the lab. It has its own network, host name and files in /etc. It shares everything else
// with the system, such as the programs, the home directories and /tmp.
//
// A machine consists of namespaces. Nothing remains of it when it is closed and no process runs on it.
type Machine struct {
	// Name is also the host name.
	Name string `json:"name"`
	// Addresses are the first ones of the network interface eth0.
	Addresses

	namespaces []*os.File // in the order of namespaceTypes
}

// namespaceTypes are the namespaces of a machine.
var namespaceTypes = []struct {
	file   string // in /proc/<pid>/ns
	flag   int
	option string // of the program nsenter
}{
	{"net", unix.CLONE_NEWNET, "--net"},
	{"uts", unix.CLONE_NEWUTS, "--uts"},
	{"mnt", unix.CLONE_NEWNS, "--mount"},
}

// etcSetup makes changes to /etc in the current mount namespace invisible to the rest of the system.
type etcSetup func() error

// newMachine creates a machine without any network interface except lo.
func newMachine(name string, setUpEtc etcSetup) (*Machine, error) {
	m := &Machine{Name: name}
	err := onNewThread(func() error {
		if err := unix.Unshare(unix.CLONE_NEWNET | unix.CLONE_NEWUTS | unix.CLONE_NEWNS); err != nil {
			return os.NewSyscallError("unshare", err)
		}
		for _, namespace := range namespaceTypes {
			file, err := os.Open(filepath.Join("/proc/thread-self/ns", namespace.file))
			if err != nil {
				return err
			}
			m.namespaces = append(m.namespaces, file)
		}
		if err := unix.Sethostname([]byte(name)); err != nil {
			return os.NewSyscallError("sethostname", err)
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			return fmt.Errorf("cannot separate the mounts from those of the system: %w", err)
		}
		if err := replaceSys(); err != nil {
			return fmt.Errorf("cannot mount /sys: %w", err)
		}
		if err := setUpEtc(); err != nil {
			return fmt.Errorf("cannot set up /etc: %w", err)
		}
		hosts := "127.0.0.1 localhost\n127.0.1.1 " + name + "\n::1 localhost ip6-localhost ip6-loopback\n"
		if err := replaceFile("/etc/hosts", hosts, 0o644); err != nil {
			return err
		}
		return setUp("lo")
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("cannot create the machine %s: %w", name, err), m.close())
	}
	return m, nil
}

// close gives up the namespaces. They disappear when no process uses them anymore.
func (m *Machine) close() error {
	var errs []error
	for _, namespace := range m.namespaces {
		errs = append(errs, namespace.Close())
	}
	m.namespaces = nil
	return errors.Join(errs...)
}

// etcOverlay stores the changes to /etc in a new directory.
func etcOverlay(directory string) etcSetup {
	return func() error {
		upper, work := filepath.Join(directory, "upper"), filepath.Join(directory, "work")
		for _, path := range []string{upper, work} {
			if err := os.MkdirAll(path, 0o755); err != nil {
				return err
			}
		}
		return unix.Mount("overlay", "/etc", "overlay", 0, "lowerdir=/etc,upperdir="+upper+",workdir="+work)
	}
}

// etcCopy replaces /etc by a copy in a new directory. This is slower than etcOverlay, but pallium mounts overlays on
// /etc itself, and the kernel supports only two of them on top of each other.
func etcCopy(directory string) etcSetup {
	return func() error {
		if out, err := exec.Command("cp", "--archive", "/etc/.", directory).CombinedOutput(); err != nil {
			return fmt.Errorf("cannot copy /etc: %w: %s", err, out)
		}
		return unix.Mount(directory, "/etc", "", unix.MS_BIND, "")
	}
}

// replaceSys mounts a new /sys, because /sys/class/net belongs to the network namespace in which it has been mounted.
func replaceSys() error {
	// Other file systems that are mounted there have to remain. Which ones there are depends on the kernel.
	var mounts []*os.File
	for _, path := range []string{"/sys/fs/cgroup", "/sys/fs/selinux", "/sys/kernel/security"} {
		file, err := os.OpenFile(path, unix.O_PATH, 0)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		defer file.Close()
		mounts = append(mounts, file)
	}
	if err := unix.Mount("sysfs", "/sys", "sysfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return err
	}
	for _, mount := range mounts {
		source := fmt.Sprintf("/proc/thread-self/fd/%d", mount.Fd())
		if err := unix.Mount(source, mount.Name(), "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return &os.PathError{Op: "mount", Path: mount.Name(), Err: err}
		}
	}
	return nil
}

// onNewThread runs a function on a thread of its own, which it can move to other namespaces.
func onNewThread(f func() error) error {
	result := make(chan error)
	go func() {
		// The thread ends with the goroutine, because it is not unlocked.
		runtime.LockOSThread()
		if unix.Gettid() != unix.Getpid() {
			err := errors.New("the function has ended its goroutine") // for example with t.Fatal
			defer func() { result <- err }()
			err = f()
			return
		}
		// The main thread is an exception. It would keep the namespaces until the program ends. While this goroutine
		// occupies it, the function gets another thread.
		defer runtime.UnlockOSThread()
		result <- onNewThread(f)
	}()
	return <-result
}

// Do runs a function that uses the network and the files of the machine.
//
// Only the goroutine of the function runs on the machine. If it starts others, they do not. This matters for functions
// like net.Dial, which start a goroutine to look up a name. They work with IP addresses.
func (m *Machine) Do(f func() error) error {
	return onNewThread(func() error {
		// The mount namespace cannot be changed while the thread shares its working directory with others.
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			return os.NewSyscallError("unshare", err)
		}
		if len(m.namespaces) == 0 {
			return m.errClosed()
		}
		for i, namespace := range m.namespaces {
			if err := unix.Setns(int(namespace.Fd()), namespaceTypes[i].flag); err != nil {
				return fmt.Errorf("cannot enter the machine %s: %w", m.Name, err)
			}
		}
		return f()
	})
}

func (m *Machine) errClosed() error {
	return fmt.Errorf("the machine %s does not exist anymore", m.Name)
}

// Command returns a command that runs a program on the machine as root. As the program replaces the ones that enter the
// machine, the command behaves as if it ran the program directly: signals reach it, and it can use a terminal.
func (m *Machine) Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	script := "exec nsenter"
	for i, namespace := range m.namespaces {
		script += fmt.Sprintf(" %s=/proc/%d/fd/%d", namespaceTypes[i].option, os.Getpid(), namespace.Fd())
	}
	// A process that enters a mount namespace loses its working directory. Old versions of nsenter have no option against this.
	script += ` -- env --chdir="$PWD" "$@"`
	cmd := exec.CommandContext(ctx, "/bin/sh", slices.Concat([]string{"-c", script, "sh", name}, args)...)
	if len(m.namespaces) == 0 {
		cmd.Err = m.errClosed() // Otherwise, the program would run outside of the lab.
	}
	return cmd
}

// CommandAs returns a command that runs a program on the machine as another user, in the environment that this user has
// after a login. The services of the user must run, as after a login, if the program needs D-Bus.
func (m *Machine) CommandAs(ctx context.Context, account *user.User, name string, args ...string) *exec.Cmd {
	options := []string{"--reuid=" + account.Uid, "--regid=" + account.Gid, "--init-groups"}
	if keepsParentDeathSignal() {
		options = append(options, "--pdeathsig=keep")
	}
	cmd := m.Command(ctx, "setpriv", slices.Concat(options, []string{"--", name}, args)...)
	runtimeDirectory := "/run/user/" + account.Uid
	cmd.Env = append(os.Environ(),
		"HOME="+account.HomeDir,
		"USER="+account.Username,
		"LOGNAME="+account.Username,
		"XDG_RUNTIME_DIR="+runtimeDirectory,
		"DBUS_SESSION_BUS_ADDRESS=unix:path="+runtimeDirectory+"/bus")
	return cmd
}

// keepsParentDeathSignal says whether setpriv has an option without which SysProcAttr.Pdeathsig has no effect. Systems such as
// CentOS Stream 8 have an older version. There, programs can remain if a test ends unexpectedly.
var keepsParentDeathSignal = sync.OnceValue(func() bool {
	return exec.Command("setpriv", "--pdeathsig=keep", "true").Run() == nil
})

// run runs a program as root and returns its output. The error contains what the program has written to standard error.
func (m *Machine) run(ctx context.Context, input, name string, args ...string) (string, error) {
	cmd := m.Command(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// The context explains better than "signal: killed" why the program was stopped.
		err = errors.Join(err, context.Cause(ctx))
		err = fmt.Errorf("%s on the machine %s: %w: %s", name, m.Name, err, bytes.TrimSpace(stderr.Bytes()))
		return stdout.String(), err
	}
	return stdout.String(), nil
}

// dial connects to a server from the machine.
func (m *Machine) dial(ctx context.Context, network string, address netip.AddrPort) (net.Conn, error) {
	var conn net.Conn
	err := m.Do(func() (err error) {
		conn, err = new(net.Dialer).DialContext(ctx, network, address.String())
		return err
	})
	return conn, err
}

// listenConfig allows listening on an address before the machine has it, for example that of a VPN server.
var listenConfig = net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
	var err error
	controlErr := conn.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_FREEBIND, 1)
	})
	return errors.Join(err, controlErr)
}}

// writeEtc replaces a file in the directory /etc of the machine.
func (m *Machine) writeEtc(name, content string, mode os.FileMode) error {
	return m.Do(func() error { return replaceFile(filepath.Join("/etc", name), content, mode) })
}

// replaceFile creates a file. It removes an existing one first, because that could be a symbolic link to a file outside
// of /etc, which belongs to the system.
func replaceFile(path, content string, mode os.FileMode) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return writeFile(path, content, mode)
}

// writeFile creates a file with these permissions, whatever the umask is.
func writeFile(path, content string, mode os.FileMode) error {
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// appendFile adds something to the end of a file.
func appendFile(path, content string) error {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = file.WriteString(content)
	return errors.Join(err, file.Close())
}

// addUser creates a user who exists only on this machine and has no home directory.
func (m *Machine) addUser(ctx context.Context, login Credentials) error {
	_, err := m.run(ctx, "", "useradd", "--no-create-home", "--home-dir", "/", "--shell", "/bin/sh", login.Username)
	if err != nil {
		return err
	}
	return m.setPassword(ctx, login)
}

// setPassword uses a hash function that is fast. With the usual one, a server needs a third of a second for every login in
// a virtual machine without hardware support, and much longer if the machine is busy.
func (m *Machine) setPassword(ctx context.Context, login Credentials) error {
	_, err := m.run(ctx, login.Username+":"+login.Password+"\n", "chpasswd", "--crypt-method", "SHA256", "--sha-rounds", "1000")
	return err
}

// writeSysctl changes a setting of the kernel for the current network namespace, such as net/ipv4/ip_forward.
func writeSysctl(name, value string) error {
	return os.WriteFile(filepath.Join("/proc/sys", name), []byte(value), 0)
}

// setUp activates a network interface of the current network namespace.
func setUp(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("cannot find the interface %s: %w", name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("cannot activate the interface %s: %w", name, err)
	}
	return nil
}
