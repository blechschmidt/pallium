package netns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// initGrace is the time that an init process has to end all programs and itself. With gVisor, there are two such processes.
const (
	initGrace      = programGrace + killTime + 2*time.Second
	guestInitGrace = programGrace + killTime + guestGrace + initGrace
)

// Namespace is a set of namespaces: network, mount, PID, IPC, UTS and, if necessary, user. It exists as long as its init
// process, which ends together with the current process at the latest.
type Namespace struct {
	init    *sysutil.Process
	proc    *os.File // the directory /proc/<pid> of the init process
	network *os.File // the network namespace
	overlay bool     // whether changes to /etc are invisible for the host
	guest   bool     // whether programs run on gVisor
	cleanup sysutil.Cleanup

	mu      sync.Mutex // allows only one request at a time
	control *ipc.Conn
}

// errNoOverlay prevents that a set changes the files of the host.
var errNoOverlay = fmt.Errorf("files in %s can only be replaced if there is a directory for the changes", etcDirectory)

// Create creates a set of namespaces. The current process must be root, either on the host or in a user namespace. If
// Create fails, nothing is left. The context applies only to the creation.
func Create(ctx context.Context, config Config) (_ *Namespace, err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("cannot create the namespaces: %w", err)
		}
	}()
	if err := errors.Join(validateMounts(config.Mounts), validateFiles(config.Files)); err != nil {
		return nil, err
	}
	n := &Namespace{overlay: config.EtcDir != "", guest: config.GVisor != nil}
	if len(config.Files) > 0 && !n.overlay {
		return nil, errNoOverlay
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, n.cleanup.Run())
		}
	}()
	if n.overlay {
		if err := n.createOverlayDirectories(config.EtcDir); err != nil {
			return nil, err
		}
	}
	if err := n.startInit(config.UserNamespace); err != nil {
		return nil, err
	}
	if _, err := n.request(ctx, controlRequest{Setup: newSetupRequest(config)}); err != nil {
		return nil, err
	}
	if n.proc, err = os.Open(fmt.Sprintf("/proc/%d", n.init.PID())); err != nil {
		return nil, err
	}
	n.cleanup.Add(n.proc.Close)
	if n.network, err = n.openProc("ns/net", unix.O_RDONLY); err != nil {
		return nil, err
	}
	n.cleanup.Add(n.network.Close) // An open file would keep the network namespace alive.
	return n, nil
}

// openProc opens a file in the directory /proc/<pid> of the init process. After the end of the process, this fails, even
// if there is another process with the same ID.
func (n *Namespace) openProc(name string, flags int) (*os.File, error) {
	var fd int
	var openErr error
	proc, err := n.proc.SyscallConn() // In contrast to Fd, this keeps the file from being closed meanwhile.
	if err == nil {
		err = proc.Control(func(directory uintptr) {
			fd, openErr = unix.Openat(int(directory), name, flags|unix.O_CLOEXEC, 0)
		})
	}
	if err != nil {
		return nil, err
	}
	if openErr != nil {
		return nil, &os.PathError{Op: "openat", Path: filepath.Join(n.proc.Name(), name), Err: openErr}
	}
	return os.NewFile(uintptr(fd), name), nil
}

// createOverlayDirectories creates the directories that the kernel needs for the overlay on /etc.
func (n *Namespace) createOverlayDirectories(parent string) error {
	for _, name := range []string{upperName, workName} {
		path := filepath.Join(parent, name)
		if err := os.Mkdir(path, createdMode); err != nil {
			return err
		}
		n.cleanup.Add(func() error { return os.RemoveAll(path) })
		// The upper directory determines the permissions of /etc in the namespaces, so they must not depend on the umask.
		if err := os.Chmod(path, createdMode); err != nil {
			return err
		}
	}
	return nil
}

func (n *Namespace) startInit(userNamespace bool) error {
	conn, file, err := ipc.Pair()
	if err != nil {
		return err
	}
	defer file.Close()
	n.control = conn
	n.cleanup.Add(conn.Close)

	cmd := reexec.Command(initRole)
	cmd.ExtraFiles = []*os.File{file}
	if userNamespace {
		// Programs that run as root in the namespaces must not be able to change pallium. With root privileges on the host,
		// this would be futile.
		if cmd, err = reexec.SealedCommand(initRole, file); err != nil {
			return err
		}
	}
	cmd.Env = []string{} // Programs can read the environment of the init process.
	// Through a pipe, because programs that run as root could open the terminal of the user through /proc/1/fd otherwise.
	cmd.Stderr = struct{ io.Writer }{os.Stderr}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWNET | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
	}
	if userNamespace {
		sysutil.MapUser(cmd.SysProcAttr, security.User{}, security.User{})
	}
	if n.init, err = sysutil.Start(cmd); err != nil {
		return err
	}
	n.cleanup.Add(n.EndPrograms)
	return nil
}

// EndPrograms ends all programs in the namespaces, including the init process. Programs have a short time to end by
// themselves. Of the namespaces, only the network remains until Close is called, so that the programs can use it up to
// their end, and the kernel can deliver what they have sent.
func (n *Namespace) EndPrograms() error {
	n.control.CloseWrite() // tells the init process to end, unless it has already ended
	grace := initGrace
	if n.guest {
		grace = guestInitGrace
	}
	select {
	case <-n.init.Done():
		return nil
	case <-time.After(grace):
		return n.init.Stop(0)
	}
}

// request sends a request to the init process and waits for its answer. After an error of the context, the connection
// cannot be used any more.
func (n *Namespace) request(ctx context.Context, request controlRequest) (controlResponse, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { n.control.SetReceiveDeadline(time.Now()) })
	defer stop()
	var response controlResponse
	if err := n.control.Send(request); err != nil {
		return response, n.explain(err)
	}
	_, err := n.control.Receive(&response, 0)
	switch {
	case ctx.Err() != nil:
		return response, context.Cause(ctx)
	case err != nil:
		return response, n.explain(err)
	default:
		return response, response.Error.Err()
	}
}

// explain replaces an error of the connection by the reason, if the init process has ended.
func (n *Namespace) explain(err error) error {
	if err != io.EOF && !errors.Is(err, unix.EPIPE) {
		return err
	}
	select {
	case <-n.init.Done():
		if err := n.init.Wait(); err != nil {
			return fmt.Errorf("the init process has ended unexpectedly: %w", err)
		}
		return errInitEnded
	case <-time.After(killTime):
		return errors.New("the init process has closed the connection")
	}
}

// PID returns the process ID of the init process. The files in /proc/<pid>/ns refer to the namespaces.
func (n *Namespace) PID() int { return n.init.PID() }

// Programs returns the process IDs of all programs in the namespaces, as the current process sees them. If the namespaces
// do not exist any more, there are none.
func (n *Namespace) Programs() ([]int, error) {
	namespace, err := n.openProc("ns/pid", unix.O_RDONLY)
	if err != nil {
		select {
		case <-n.Done():
			return nil, nil
		default:
			return nil, err
		}
	}
	defer namespace.Close()
	own, err := namespace.Stat()
	if err != nil {
		return nil, err
	}
	paths, err := filepath.Glob("/proc/[0-9]*/ns/pid")
	if err != nil {
		return nil, err
	}
	var programs []int
	for _, path := range paths {
		other, err := os.Stat(path)
		if err != nil || !os.SameFile(own, other) {
			continue // The process has ended, or it belongs to someone else.
		}
		if pid, err := strconv.Atoi(strings.Split(path, "/")[2]); err == nil && pid != n.PID() {
			programs = append(programs, pid)
		}
	}
	return programs, nil
}

// Done returns a channel that is closed when the namespaces do not exist any more.
func (n *Namespace) Done() <-chan struct{} { return n.init.Done() }

// Close removes the namespaces. If there are still programs in them, it calls EndPrograms.
func (n *Namespace) Close() error { return n.cleanup.Run() }

// ReplaceFiles replaces files in /etc of the namespaces. The files of the host do not change.
func (n *Namespace) ReplaceFiles(ctx context.Context, files map[string]File) error {
	if len(files) == 0 {
		return nil
	}
	if !n.overlay {
		return errNoOverlay
	}
	_, err := n.request(ctx, controlRequest{Files: files})
	return err
}

// ReadFile returns the content of a file as the programs in the namespaces see it. It must not be large.
func (n *Namespace) ReadFile(ctx context.Context, path string) ([]byte, error) {
	response, err := n.request(ctx, controlRequest{Read: ipc.Bytes(path)})
	return response.Content, err
}

// Mount carries out further mounts. Programs that are already running see the changes, too.
func (n *Namespace) Mount(ctx context.Context, mounts []Mount) error {
	if len(mounts) == 0 {
		return nil
	}
	_, err := n.request(ctx, controlRequest{Mounts: encodeMounts(mounts)})
	return err
}

// Separate gives the programs in the namespaces another directory in place of one of the host, so that they can create files
// there which nobody else sees. This is useful for /run, where they store PID files and their state, for example.
//
// The directory still contains the directories and sockets of the original one, because the programs can need services of the
// host. But it does not contain those with the given names, and no regular files, which only describe programs of the host.
// If there is no such directory, nothing changes.
func (n *Namespace) Separate(ctx context.Context, directory string, without ...string) error {
	_, err := n.request(ctx, controlRequest{Separate: &separation{ipc.Bytes(directory), without}})
	return err
}

// StartGuest starts gVisor, on which all programs in the namespaces run from now on. The interfaces and routes have to exist
// already, because gVisor reads them only once.
func (n *Namespace) StartGuest(ctx context.Context) error {
	_, err := n.request(ctx, controlRequest{StartGuest: true})
	return err
}

// Start starts a program in the namespaces. The context applies only to the start. Close the result.
func (n *Namespace) Start(ctx context.Context, program Program) (*Process, error) {
	conn, file, err := ipc.Pair()
	if err != nil {
		return nil, err
	}
	err = n.connect(file)
	file.Close()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return startProgram(ctx, conn, program)
}

// OpenRoot returns the root directory of the namespaces, for the system call openat2 with the flag RESOLVE_IN_ROOT. With
// any other way to open a file in it, symbolic links can lead out of the namespaces.
func (n *Namespace) OpenRoot() (*os.File, error) {
	root, err := n.openProc("root", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, fmt.Errorf("cannot open the root directory of the namespaces: %w", err)
	}
	return root, nil
}

// connect passes a connection to a client on to the init process, which starts a program for the client.
func (n *Namespace) connect(client *os.File) error {
	if err := n.control.Send(controlRequest{}, client); err != nil {
		return n.explain(err)
	}
	return nil
}

// Do calls a function on a thread in the network namespace. Sockets that the function creates belong to this namespace
// forever, and can be used outside of the function.
//
// The function must not start goroutines, because they run on other threads. This includes functions that do this
// internally, for example net.Dial if it has to resolve a name. It must also not start processes, see StartHelper.
func (n *Namespace) Do(f func() error) error {
	return sysutil.OnNewThread(func() error {
		if err := n.enter(); err != nil {
			return err
		}
		return f()
	})
}

// enter moves the calling thread to the network namespace.
func (n *Namespace) enter() error {
	var switchErr error
	network, err := n.network.SyscallConn() // In contrast to Fd, this keeps the file from being closed meanwhile.
	if err == nil {
		err = network.Control(func(fd uintptr) { switchErr = unix.Setns(int(fd), unix.CLONE_NEWNET) })
	}
	if err := errors.Join(err, switchErr); err != nil {
		return fmt.Errorf("cannot switch to the network namespace: %w", err)
	}
	return nil
}

// StartHelper starts a program that shares only the network namespace. Everything else is that of the current process, so
// the programs in the namespaces do not see it. End it before the namespaces, which it would keep alive otherwise.
func (n *Namespace) StartHelper(cmd *exec.Cmd) (*sysutil.Process, error) {
	return sysutil.StartAfter(n.enter, cmd)
}

// Netlink returns a handle to configure the interfaces, addresses and routes in the network namespace. It can be used on
// any thread. Close it after use, because it keeps the network namespace alive.
func (n *Namespace) Netlink() (*netlink.Handle, error) {
	var handle *netlink.Handle
	err := n.Do(func() (err error) {
		handle, err = netlink.NewHandle(unix.NETLINK_ROUTE)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("cannot access the network configuration: %w", err)
	}
	return handle, nil
}
