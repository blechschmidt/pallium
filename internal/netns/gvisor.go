package netns

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/terminal"
)

// The paths in the mount namespace of runsc. The programs only see what is in guestRoot.
const (
	guestRoot     = "/guest"
	bundlePath    = "/bundle"
	statePath     = "/state"
	runscPath     = "/gvisor/" + gvisor.Program
	companionPath = "/gvisor/" + gvisor.CompanionDirectory
)

// The files that every process of runsc inherits after its standard files. The files of the program follow, the first of which
// is a connection for the process of pallium on gVisor.
const (
	executableFile = 3 + iota
	descriptionFile
	firstGuestFile
)

const (
	// guestGrace is the time that gVisor has to end after the end of its programs.
	guestGrace = 3 * time.Second
	// guestInitID is the ID of the user and the group for the init process on gVisor. It is the largest one that exists.
	guestInitID = math.MaxUint32 - 1
)

var runscLayout = gvisor.Layout{Root: guestRoot, Bundle: bundlePath, State: statePath}

// rootCapabilities are those of programs that run as root on gVisor. They have no effect on the system. gVisor knows further
// ones, but old releases do not.
var rootCapabilities = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID",
	"CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW",
	"CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_NICE",
	"CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
	"CAP_SETFCAP", "CAP_SYSLOG", "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ",
}

// guestFiles contains what runsc needs from the host. These files are mounts without a place. In contrast to other open files,
// they can still get one after the set has got another root directory.
type guestFiles struct {
	runsc, null *os.File
	companions  *os.File // can be nil
}

// openGuestFiles returns nil if the set does not use gVisor.
func openGuestFiles(installation *gvisor.Installation) (_ *guestFiles, err error) {
	if installation == nil {
		return nil, nil
	}
	// runsc needs this system call. All others that are necessary for gVisor are older, or part of the kernel of Red Hat Enterprise
	// Linux 8, which does not have this one.
	process, err := unix.PidfdOpen(os.Getpid(), 0)
	if err == nil {
		unix.Close(process)
	} else if errors.Is(err, unix.ENOSYS) {
		return nil, fmt.Errorf("gVisor requires Linux 5.3 or later: %w", err)
	}
	f := new(guestFiles)
	defer func() {
		if err != nil {
			f.close()
		}
	}()
	if f.runsc, err = cloneMount(installation.Runsc, 0); err != nil {
		return nil, err
	}
	if f.null, err = cloneMount(os.DevNull, 0); err != nil {
		return nil, err
	}
	if installation.Companions != "" {
		if f.companions, err = cloneMount(installation.Companions, 0); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func (f *guestFiles) close() { closeAll([]*os.File{f.runsc, f.null, f.companions}) }

// cloneMount returns a second mount of a file or directory. It does not have a place yet.
func cloneMount(path string, flags uint) (*os.File, error) {
	fd, err := unix.OpenTree(unix.AT_FDCWD, path, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|flags)
	if err != nil {
		return nil, &fs.PathError{Op: "open_tree", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// attach gives a mount from cloneMount a place.
func attach(mount *os.File, path string) error {
	if err := unix.MoveMount(int(mount.Fd()), "", unix.AT_FDCWD, path, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return &fs.PathError{Op: "move_mount", Path: path, Err: err}
	}
	return nil
}

// guestKernel is gVisor, a kernel on which the programs of the set run instead of on that of the host.
//
// The init process controls it with runsc. The first process on gVisor is a second init process. It does not start any programs,
// but ends all of them together with the session. Each program has a wrapper, which starts it and reports its end. Both are
// processes of pallium.
type guestKernel struct {
	server     *server
	program    string       // the path of runsc
	enter      func() error // moves the current thread to the mount namespace of runsc
	null       *os.File     // /dev/null in this namespace
	executable *os.File     // of pallium

	conn   *ipc.Conn       // to the init process on gVisor
	runsc  *runningProgram // ends together with gVisor
	output *sysutil.Output // of runsc
	ready  chan struct{}   // is closed as soon as programs can start
}

// startGuest starts gVisor. The network and the mounts of the set have to be complete. If gVisor ends later without a request,
// the given function gets the reason.
func (s *server) startGuest(files *guestFiles, failed func(error)) error {
	g := &guestKernel{server: s, program: runscPath, ready: make(chan struct{})}
	if err := g.boot(files); err != nil {
		return fmt.Errorf("cannot start gVisor: %w", err)
	}
	close(g.ready)
	go func() {
		<-g.runsc.done
		if !s.isEnding() {
			failed(fmt.Errorf("gVisor has ended unexpectedly: %w", g.explain(g.runsc, g.output)))
		}
	}()
	return nil
}

// boot starts gVisor and its init process, and waits until this one is ready.
func (g *guestKernel) boot(files *guestFiles) (err error) {
	if g.executable, err = os.Open("/proc/self/exe"); err != nil {
		return err
	}
	if err := g.createMounts(files); err != nil {
		return err
	}
	conn, file, err := ipc.Pair()
	if err != nil {
		return err
	}
	g.conn = conn
	g.runsc, g.output, err = g.runRunsc(runscLayout.RunArgs, g.null, []*os.File{file}, noTerminal)
	file.Close()
	if err != nil {
		return err
	}
	g.server.reports.Done() // Nobody waits for its end.
	g.server.guest.Store(g) // From now on, the end of the session includes that of gVisor.
	if _, err := conn.Receive(new(guestReady), 0); err != nil {
		return g.explain(g.runsc, g.output)
	}
	return nil
}

// createMounts creates the mount namespace of runsc. It contains the root directory of the set, and otherwise only what runsc
// needs. This does not have to exist in the set, for example because the profile excludes it, and the programs must not see it.
func (g *guestKernel) createMounts(files *guestFiles) error {
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}
	// From now on, further mounts in the set also appear in the other namespace.
	if err := mount("", "/", "", unix.MS_SHARED|unix.MS_REC, ""); err != nil {
		return err
	}
	root, err := cloneMount("/", unix.AT_RECURSIVE)
	if err != nil {
		return err
	}
	defer root.Close()
	return sysutil.OnNewThread(func() error {
		if err := unix.Unshare(unix.CLONE_FS | unix.CLONE_NEWNS); err != nil {
			return fmt.Errorf("cannot create a mount namespace: %w", err)
		}
		if err := mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
			return err
		}
		if err := replaceRootForRunsc(files, root); err != nil {
			return err
		}
		first := gvisor.Process{
			Args: reexec.Command(guestInitRole).Args,
			// In contrast to Linux, gVisor does not protect the init process from signals. No user has this ID.
			UID: guestInitID, GID: guestInitID,
			// It has to be able to end the programs of all users.
			Capabilities: []string{"CAP_KILL"},
		}
		configuration, err := runscLayout.Configuration(first, hostname)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(bundlePath, gvisor.ConfigurationName), configuration, 0o600); err != nil {
			return err
		}
		namespace, err := os.Open("/proc/thread-self/ns/mnt")
		if err != nil {
			return err
		}
		g.enter = func() error {
			if err := unix.Unshare(unix.CLONE_FS); err != nil {
				return err
			}
			return unix.Setns(int(namespace.Fd()), unix.CLONE_NEWNS)
		}
		g.null, err = os.OpenFile(os.DevNull, os.O_RDWR, 0)
		return err
	})
}

// replaceRootForRunsc gives the current thread, which has a mount namespace of its own, the root directory for runsc.
func replaceRootForRunsc(files *guestFiles, root *os.File) error {
	// This directory exists in every set. Its content does not matter any more, because the root directory has been cloned.
	const staging = "/proc"
	if err := mount("tmpfs", staging, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755"); err != nil {
		return err
	}
	if err := unix.Chdir(staging); err != nil {
		return err
	}
	relative := func(path string) string { return path[1:] }
	for _, directory := range []string{
		"/proc", filepath.Dir(os.DevNull), "/tmp", filepath.Dir(runscPath), companionPath, guestRoot, bundlePath, statePath,
	} {
		if err := os.Mkdir(relative(directory), createdMode); err != nil {
			return err
		}
	}
	for _, file := range []string{runscPath, os.DevNull} {
		if err := os.WriteFile(relative(file), nil, createdMode); err != nil {
			return err
		}
	}
	err := errors.Join(
		attach(files.runsc, relative(runscPath)), attach(files.null, relative(os.DevNull)), attach(root, relative(guestRoot)),
	)
	if err == nil && files.companions != nil {
		err = attach(files.companions, relative(companionPath))
	}
	if err != nil {
		return err
	}
	if err := mount("", relative(guestRoot), "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		return err
	}
	if err := mount("proc", "proc", "proc", systemMountFlags, ""); err != nil {
		return err
	}
	// gVisor mounts its own file systems there. A program that runs as root can remove them, and must not find those of the host.
	for _, name := range gvisor.OwnDirectories {
		directory := relative(guestRoot + name)
		if info, err := os.Lstat(directory); err != nil || !info.IsDir() {
			continue
		}
		if err := mount("tmpfs", directory, "tmpfs", systemMountFlags|unix.MS_RDONLY, "mode=0755"); err != nil {
			return err
		}
	}
	// As in replaceRoot, the old root directory is on top of the new one for a moment.
	if err := unix.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("cannot unmount the old root directory: %w", err)
	}
	return unix.Chdir("/")
}

// noTerminal and standardInput are the possible values of a parameter of runRunsc.
const (
	noTerminal    = -1
	standardInput = 0
)

// runRunsc starts runsc. The first of the files is a connection for the process of pallium on gVisor, and the others are the
// files of the program. The last argument says which of these is the terminal that runsc has to control.
func (g *guestKernel) runRunsc(
	args func(executable int, files ...gvisor.File) []string, description *os.File, files []*os.File, controlling int,
) (*runningProgram, *sysutil.Output, error) {
	output, file, err := sysutil.NewOutput(nil)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	attributes := &syscall.ProcAttr{Dir: "/", Env: []string{}, Sys: &syscall.SysProcAttr{Setsid: true}}
	// In this way, the messages of runsc do not become a part of the output of the program.
	for _, file := range append([]*os.File{g.null, file, file, g.executable, description}, files...) {
		attributes.Files = append(attributes.Files, file.Fd())
	}
	mapping := []gvisor.File{{Runsc: firstGuestFile, Program: connectionFile}}
	for i := range files[1:] {
		mapping = append(mapping, gvisor.File{Runsc: firstGuestFile + 1 + i, Program: guestFile(i, controlling != noTerminal)})
	}
	if controlling != noTerminal {
		attributes.Sys.Setctty, attributes.Sys.Ctty = true, firstGuestFile+1+controlling
	}
	program, err := g.server.fork(g.program, args(executableFile, mapping...), attributes, g.enter)
	if errors.Is(err, unix.ENOENT) { // The program itself exists.
		err = fmt.Errorf("it is not a statically linked program, and nothing else is available to it: %w", err)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("cannot start %s: %w", gvisor.Program, err)
	}
	return program, output, nil
}

// explain returns the reason why a process of runsc has ended or has to end.
func (g *guestKernel) explain(program *runningProgram, output *sysutil.Output) error {
	select {
	case <-program.done:
		return output.Explain(gvisor.Program, sysutil.StatusError(syscall.WaitStatus(program.status)), "")
	case <-time.After(killTime):
		return output.Describe(gvisor.Program + " does not answer any more")
	}
}

// end ends all programs, and then gVisor itself.
func (g *guestKernel) end() {
	g.conn.Close() // The init process on gVisor notices this.
	select {
	case <-g.ready:
	default:
		return // There are no programs yet.
	}
	select {
	case <-g.runsc.done:
	case <-time.After(programGrace + killTime + guestGrace):
	}
}

// startOnGuest starts a program on gVisor.
func (s *server) startOnGuest(request programRequest, files []*os.File) (*startedProgram, error) {
	if g := s.guest.Load(); g != nil {
		select {
		case <-g.ready:
			return g.start(request, files)
		default:
		}
	}
	return nil, errors.New("gVisor is not ready yet")
}

func (g *guestKernel) start(request programRequest, files []*os.File) (_ *startedProgram, err error) {
	program, started, controlling := &guestProgram{kernel: g}, new(startedProgram), noTerminal
	defer func() {
		if err != nil {
			program.finish(nil, nil)
			started.controller.Close() // allows nil
		}
	}()
	switch {
	case request.Terminal != nil:
		controller, programTerminal, err := terminal.Open(*request.Terminal)
		if err != nil {
			return nil, err
		}
		defer programTerminal.Close()
		started.controller, controlling = controller, standardInput
		files = append([]*os.File{programTerminal, programTerminal, programTerminal}, files...)
	case len(files) < standardFiles:
		return nil, errMissingFiles
	default:
		if program.stdio, err = newStdio(files[:standardFiles]); err != nil {
			return nil, fmt.Errorf("cannot pass on the standard files: %w", err)
		}
		defer program.stdio.close()
		files = append(program.stdio.files[:standardFiles:standardFiles], files[standardFiles:]...)
	}

	message := guestRequest{
		Program: request, UserNamespace: g.server.userNamespace, Restrictions: g.server.restrictions,
		Files: len(files) - standardFiles, Terminal: request.Terminal != nil,
	}
	message.Program.Terminal = nil
	// The keyrings of the host do not exist on gVisor.
	message.Restrictions.DisableKeyrings = false
	if request.Umask == nil { // The wrapper does not inherit that of this process.
		umask, err := sysutil.Umask()
		if err != nil {
			return nil, err
		}
		message.Program.Umask = &umask
	}
	if program.stdio != nil {
		message.Position, message.Joined = program.stdio.position, program.stdio.joined
	}
	wrapper := gvisor.Process{Args: reexec.Command(guestProgramRole).Args, Terminal: message.Terminal}
	switch user := request.User; {
	case user == nil:
		wrapper.Capabilities = rootCapabilities
	case g.server.userNamespace:
		// The wrapper gives the program a user namespace in which it has the ID of the user.
		wrapper.Capabilities = []string{"CAP_SETFCAP"}
	default:
		wrapper.UID, wrapper.GID, wrapper.Groups = uint32(user.UID), uint32(user.GID), user.Groups
		if user.UID == 0 {
			wrapper.Capabilities = rootCapabilities
		}
		message.Program.User = nil
	}
	if program.process, err = g.wrap(wrapper, message, files, controlling); err != nil {
		return nil, err
	}
	started.program, started.pid, started.directory = program, program.process.PID, program.process.Dir
	return started, nil
}

// wrap starts the wrapper of a program, and waits until this one has started the program.
func (g *guestKernel) wrap(wrapper gvisor.Process, message guestRequest, files []*os.File, controlling int) (*Process, error) {
	content, err := wrapper.Encode()
	if err != nil {
		return nil, err
	}
	description, err := sysutil.MemoryFile("process", string(content))
	if err != nil {
		return nil, err
	}
	defer description.Close()
	conn, file, err := ipc.Pair()
	if err != nil {
		return nil, err
	}
	args := func(executable int, files ...gvisor.File) []string {
		return runscLayout.ExecArgs(fmt.Sprintf("/proc/self/fd/%d", descriptionFile), executable, files...)
	}
	runsc, output, err := g.runRunsc(args, description, append([]*os.File{file}, files...), controlling)
	file.Close()
	if err != nil {
		conn.Close()
		return nil, err
	}
	process, err := requestProgram(context.Background(), conn, message, nil, false)
	if err != nil {
		g.server.reports.Done() // The client gets the error instead of an exit status.
		if err == errInitEnded {
			err = fmt.Errorf("cannot start a program on gVisor: %w", g.explain(runsc, output))
		}
		return nil, err
	}
	return process, nil
}

// guestProgram is a program on gVisor.
type guestProgram struct {
	kernel  *guestKernel
	process *Process
	stdio   *stdio // nil if the program has a terminal
}

func (p *guestProgram) signal(signal syscall.Signal) { p.process.Signal(signal) }

func (p *guestProgram) end() { p.process.Close() }

func (p *guestProgram) wait(ending <-chan struct{}) programResponse {
	status, err := p.process.Wait()
	p.process.Close()
	response := exited(status)
	if err == errInitEnded {
		response = p.kernel.lostResponse()
	} else if err != nil {
		response = programResponse{Error: ipc.NewError(err)}
	}
	if err := p.finish(p.process.position, ending); err != nil && response.Error == nil {
		response = programResponse{Error: ipc.NewError(err)}
	}
	return response
}

// finish passes on the rest of the output of the program. The position is that of its standard input, or nil. For ending, see
// [awaitOutput].
func (p *guestProgram) finish(position *int64, ending <-chan struct{}) error {
	if p.stdio == nil {
		return nil
	}
	return awaitOutput(func() error { return p.stdio.finish(position) }, ending, p.kernel.server.closing)
}

// lostResponse returns the last message for the client of a program whose wrapper has ended without a report.
func (g *guestKernel) lostResponse() programResponse {
	if !g.server.isEnding() {
		select {
		case <-g.runsc.done:
			return programResponse{Error: ipc.NewError(errors.New("gVisor has ended unexpectedly"))}
		case <-time.After(killTime):
		}
	}
	// Only this signal can end a wrapper. If the program has sent it to all processes, it has survived itself, but nobody can
	// tell any more how it ends.
	return exited(syscall.WaitStatus(unix.SIGKILL))
}
