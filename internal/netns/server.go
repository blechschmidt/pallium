package netns

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/terminal"
)

const (
	// programGrace is the time that programs have to end after SIGTERM.
	programGrace = 2 * time.Second
	// defaultPath is used if a program has no PATH, as in the C library.
	defaultPath = "/bin:/usr/bin"

	// minThreads is the minimum number of threads that execute Go code, even if there are fewer processors. See [server.fork].
	minThreads = 16
	// startsPerCollection is the number of starts after which the process collects garbage, and memoryLimit its size in bytes from which
	// on it does so at any time. See [server.fork].
	startsPerCollection = 200
	memoryLimit         = 64 << 20
)

// endingSignals are those after which a program has to end soon, see [foregroundGrace]. After others, for example because of
// Ctrl+C, the user may still want to read what the program has written.
var endingSignals = []syscall.Signal{unix.SIGHUP, unix.SIGTERM, unix.SIGKILL}

// errMissingFiles means that a client has not followed the protocol.
var errMissingFiles = errors.New("cannot start the program: standard input, output or error is missing")

// server is the part of the init process that starts programs and collects ended processes.
//
// The process must not start other processes in any other way, for example with os/exec, because the server collects
// all of them.
type server struct {
	userNamespace bool
	restrictions  Restrictions
	reports       sync.WaitGroup // the clients that have to be told that their program has ended
	// usesGuest says that programs only run on gVisor. As long as guest is nil, they cannot start.
	usesGuest bool
	guest     atomic.Pointer[guestKernel]
	// closing is closed when the session has ended all programs, see [awaitOutput].
	closing chan struct{}
	// starts contains a value for each program that is being started, and limits their number, see fork.
	starts chan struct{}

	// mu protects the following fields. It also makes sure that a signal cannot hit a new process with the same ID.
	mu       sync.Mutex
	programs map[int]*runningProgram
	ending   bool // whether no more programs can be started
	starting int  // the number of programs that are being started
	started  int  // the number of those whose start has ended since the last garbage collection
	// ended contains the processes that the server has collected meanwhile without knowing them. One of them can be such a program.
	ended map[int]unix.WaitStatus
}

// runningProgram is a child process.
type runningProgram struct {
	server *server
	pid    int
	done   chan struct{}
	status unix.WaitStatus // valid when done is closed
}

type (
	// startedProgram is a program that has been started for a client.
	startedProgram struct {
		program    programControl
		pid        int
		directory  string
		controller *os.File // of the terminal, if the client has requested one
	}

	programControl interface {
		// signal sends a signal to the process group of the program, unless the program has already ended.
		signal(syscall.Signal)
		// end ends the process group.
		end()
		// wait waits until the program has ended, and returns the last message for the client. The channel is closed as soon as
		// the program has to end, see [awaitOutput].
		wait(ending <-chan struct{}) programResponse
	}
)

func newServer(userNamespace bool, restrictions Restrictions) *server {
	threads := max(runtime.GOMAXPROCS(0), minThreads)
	runtime.GOMAXPROCS(threads) // From now on, Go does not adapt it to the system any more.
	debug.SetGCPercent(-1)      // The server collects garbage itself, see finishStart.
	debug.SetMemoryLimit(memoryLimit)
	s := &server{
		userNamespace: userNamespace, restrictions: restrictions, closing: make(chan struct{}), starts: make(chan struct{}, threads-1),
		programs: make(map[int]*runningProgram), ended: make(map[int]unix.WaitStatus),
	}
	ended := make(chan os.Signal, 1) // One is enough, because each signal causes all ended processes to be collected.
	signal.Notify(ended, syscall.SIGCHLD)
	go func() {
		for range ended {
			s.collect()
		}
	}()
	return s
}

// serve starts a program on behalf of a client and tells the client about its end.
func (s *server) serve(conn *ipc.Conn) {
	defer conn.Close()
	var request programRequest
	files, err := conn.Receive(&request, maxProgramFiles)
	if err != nil {
		return // The client has ended.
	}
	start := s.start
	if s.usesGuest {
		start = s.startOnGuest
	}
	s.serveRequest(conn, request, files, start)
}

// serveRequest is the part of serve after the first message.
func (s *server) serveRequest(
	conn *ipc.Conn, request programRequest, files []*os.File, start func(programRequest, []*os.File) (*startedProgram, error),
) {
	started, err := start(request, files)
	closeAll(files)
	if err != nil {
		conn.Send(programResponse{Error: ipc.NewError(err)})
		return
	}
	defer s.reports.Done()
	response := programResponse{Started: started.pid, Dir: ipc.Bytes(started.directory)}
	if started.controller != nil {
		// Without closing it here, the program would not notice that the client has closed the terminal.
		err = conn.Send(response, started.controller)
		started.controller.Close()
	} else {
		err = conn.Send(response)
	}
	ending := make(chan struct{})
	requestEnd := sync.OnceFunc(func() { close(ending) })
	if err != nil {
		requestEnd()
		started.program.end()
		started.program.wait(ending)
		return
	}
	go func() {
		for {
			var request signalRequest
			if _, err := conn.Receive(&request, 0); err != nil {
				requestEnd()
				started.program.end()
				return
			}
			started.program.signal(request.Signal)
			if slices.Contains(endingSignals, request.Signal) {
				requestEnd()
			}
		}
	}()
	conn.Send(started.program.wait(ending))
}

// workingDirectory returns the directory in which a program starts. If the kernel did not find it or denied the access, the
// error would look as if this were about the program.
func (s *server) workingDirectory(request programRequest) (string, error) {
	directory := string(request.Dir)
	if directory == "" {
		return "/", nil
	}
	err := s.withAccessOf(request.User, func() error {
		_, err := os.Stat(directory + "/.") // In contrast to the directory itself, this requires the permission to enter it.
		return errors.Unwrap(err)
	})
	switch {
	case err == nil:
		return directory, nil
	case request.OptionalDir:
		return "/", nil
	default:
		return "", &fs.PathError{Op: "cannot change to the working directory", Path: directory, Err: err}
	}
}

// withAccessOf calls a function on a thread that has access to the same files as a user.
func (s *server) withAccessOf(user *User, f func() error) error {
	if user == nil || s.userNamespace { // Only one user exists in this user namespace.
		return f()
	}
	return sysutil.WithAccessOf(user.UID, user.GID, user.Groups, f)
}

// start starts a program on the kernel of the host.
func (s *server) start(request programRequest, files []*os.File) (_ *startedProgram, err error) {
	if request.Socket != nil {
		return nil, errOnlyOnGuest
	}
	directory, err := s.workingDirectory(request)
	if err != nil {
		return nil, err
	}
	args, env := ipc.Convert[string](request.Args), ipc.Convert[string](request.Env)
	if len(args) == 0 {
		return nil, errors.New("cannot start a program without a name")
	}
	if request.Terminal == nil && len(files) < standardFiles {
		return nil, errMissingFiles
	}
	path, err := lookPath(args[0], env, directory)
	if err != nil {
		return nil, fmt.Errorf("cannot start %s: %w", args[0], err)
	}

	attributes := &syscall.SysProcAttr{Setsid: true}
	if request.User != nil {
		s.setUser(attributes, *request.User)
	}
	attributes.Setctty = request.Terminal != nil || request.ownTerminal // Ctty is 0, which is standard input.
	started := &startedProgram{directory: directory}
	if request.Terminal != nil {
		var programTerminal *os.File
		if started.controller, programTerminal, err = terminal.Open(*request.Terminal); err != nil {
			return nil, err
		}
		defer programTerminal.Close()
		defer func() {
			if err != nil {
				started.controller.Close()
			}
		}()
		if attributes.Credential != nil {
			// Some programs open the terminal by its name.
			if err := programTerminal.Chown(int(attributes.Credential.Uid), -1); err != nil {
				return nil, err
			}
		}
		files = append([]*os.File{programTerminal, programTerminal, programTerminal}, files...)
	}
	program, err := s.launch(path, args, files, &syscall.ProcAttr{Dir: directory, Env: env, Sys: attributes},
		func() error { return s.prepareThread(request, attributes.Cloneflags&unix.CLONE_NEWUSER != 0) })
	if err != nil {
		if errors.Is(err, unix.ENOENT) { // lookPath has found the program itself.
			err = fmt.Errorf("its interpreter or dynamic linker is missing: %w", err)
		}
		return nil, fmt.Errorf("cannot start %s: %w", path, err)
	}
	started.program, started.pid = program, program.pid
	return started, nil
}

// launch starts a program with the given files. If the filter for system calls would keep the init process from creating the user
// namespace of the program, it starts pallium in its place, which becomes the program.
func (s *server) launch(
	path string, args []string, files []*os.File, attributes *syscall.ProcAttr, prepare func() error,
) (*runningProgram, error) {
	defer runtime.KeepAlive(files)
	for _, file := range files {
		attributes.Files = append(attributes.Files, file.Fd())
	}
	if !s.restrictions.DisableUserNamespaces || attributes.Sys.Cloneflags&unix.CLONE_NEWUSER == 0 {
		return s.fork(path, args, attributes, prepare)
	}
	executable, err := reexec.Executable()
	if err != nil {
		return nil, err
	}
	reports, report, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer reports.Close()
	attributes.Files = append(attributes.Files, report.Fd())
	program, err := s.fork(executable, launchArguments(len(files)-standardFiles, path, args), attributes, prepare)
	report.Close()
	if err != nil {
		return nil, err
	}
	if err := awaitLaunch(reports); err != nil {
		s.reports.Done() // The client gets the error instead of an exit status.
		return nil, err
	}
	return program, nil
}

// setUser makes a program run as another user than root.
func (s *server) setUser(attributes *syscall.SysProcAttr, user User) {
	if s.userNamespace {
		// Only one user exists in this user namespace. Another namespace gives them a different ID.
		sysutil.MapUser(attributes, security.User{UID: user.UID, GID: user.GID}, security.User{})
		return
	}
	attributes.Credential = &syscall.Credential{Uid: uint32(user.UID), Gid: uint32(user.GID)}
	for _, group := range user.Groups {
		attributes.Credential.Groups = append(attributes.Credential.Groups, uint32(group))
	}
}

// prepareThread changes the settings that a program inherits from the thread that starts it. They cannot be undone, so the
// thread has to end afterwards. If the program gets a new user namespace, it installs the filter against others itself.
func (s *server) prepareThread(request programRequest, newUserNamespace bool) error {
	if r := s.restrictions; request.NoNewPrivileges || r.NoNewPrivileges || r.DisableUserNamespaces || r.DisableMountNamespaces {
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			return err
		}
	}
	if s.restrictions.DisableKeyrings {
		if err := disableKeyrings(); err != nil {
			return err
		}
	}
	if s.restrictions.DisableMountNamespaces {
		if err := disableMountNamespaces(); err != nil {
			return err
		}
	}
	if request.Umask != nil {
		// By default, all threads share the umask and the working directory.
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			return err
		}
		unix.Umask(*request.Umask)
	}
	if s.restrictions.DisableUserNamespaces && !newUserNamespace {
		// Otherwise, there would be a moment in which the process belongs to the user, but has no filter yet. Another program of
		// the user could control it then.
		if err := disableUserNamespaces(); err != nil {
			return err
		}
	}
	return nil
}

// fork starts a program on a new thread for which the given function has been called. This is never the main thread, whose root
// directory is that of the process for others, see [Namespace.OpenRoot].
//
// Meanwhile, the server continues to collect processes, because other programs can delay the start for up to a minute, for example
// with a lease on the file of the program. During this time, one of the threads that execute Go code is busy, so there are more of them
// than starts. If Go collected garbage, it would wait until it can stop all threads, and everything else would stand still. That is why
// this only happens between two starts, or if the process has become unusually large.
func (s *server) fork(path string, args []string, attributes *syscall.ProcAttr, prepare func() error) (*runningProgram, error) {
	select {
	case s.starts <- struct{}{}:
		defer func() { <-s.starts }()
	case <-s.closing:
		return nil, errInitEnded
	}
	if !s.beginStart() {
		return nil, errInitEnded
	}
	var pid int
	err := sysutil.OnNewThread(func() (err error) {
		if err := prepare(); err != nil {
			return err
		}
		pid, err = syscall.ForkExec(path, args, attributes)
		return err
	})
	program, err := s.finishStart(pid, err)
	if err != nil {
		s.reports.Done()
		return nil, err
	}
	return program, nil
}

// beginStart announces the start of a program, unless the session ends.
func (s *server) beginStart() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ending {
		return false
	}
	s.starting++
	s.reports.Add(1)
	return true
}

// finishStart registers a program, unless its start has failed.
func (s *server) finishStart(pid int, err error) (*runningProgram, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status, ended := s.ended[pid]
	s.started++
	if s.starting--; s.starting == 0 {
		clear(s.ended)
		if s.started >= startsPerCollection {
			s.started = 0
			runtime.GC() // No other start can begin as long as this function has locked the mutex.
		}
	}
	program := &runningProgram{server: s, pid: pid, done: make(chan struct{})}
	switch {
	case err != nil:
		return nil, err
	case ended && unix.Kill(pid, 0) == unix.ESRCH: // Otherwise, this is the status of an older process with the same ID.
		program.status = status
		close(program.done)
	case s.ending: // endAll may not have seen it.
		unix.Kill(pid, unix.SIGKILL)
		return nil, errInitEnded
	default:
		s.programs[pid] = program
	}
	return program, nil
}

// collect collects all processes that have ended, including those whose parents have ended before them. It returns
// false if there are no processes left.
func (s *server) collect() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, unix.WNOHANG, nil)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return false
		case pid == 0:
			return true
		}
		if program := s.programs[pid]; program != nil {
			delete(s.programs, pid)
			program.status = status
			close(program.done)
		} else if s.starting > 0 {
			s.ended[pid] = status
		}
	}
}

func (p *runningProgram) signal(signal syscall.Signal) {
	p.server.mu.Lock()
	defer p.server.mu.Unlock()
	if p.server.programs[p.pid] == p {
		unix.Kill(-p.pid, signal) // Invalid signals have no effect.
	}
}

func (p *runningProgram) end() {
	p.signal(unix.SIGTERM)
	p.signal(unix.SIGCONT) // A stopped program would not notice the first signal.
	select {
	case <-p.done:
	case <-time.After(programGrace):
		p.signal(unix.SIGKILL)
	}
}

func (p *runningProgram) wait(<-chan struct{}) programResponse {
	<-p.done
	return exited(syscall.WaitStatus(p.status))
}

// errNotInPath is the reason if no directory contains a program.
var errNotInPath = &fs.PathError{Op: "search in", Path: "PATH", Err: unix.ENOENT}

// lookPath returns the path of a program. It works like exec.LookPath, but uses the environment and the working
// directory of the program. The result can be relative to the working directory.
func lookPath(name string, env []string, directory string) (string, error) {
	if strings.Contains(name, "/") {
		return name, checkExecutable(name, directory)
	}
	path := defaultPath
	for _, variable := range env { // If there are several, shells use the last one.
		if value, ok := strings.CutPrefix(variable, "PATH="); ok {
			path = value
		}
	}
	var result error = errNotInPath
	for entry := range strings.SplitSeq(path, ":") {
		candidate := filepath.Join(entry, name)
		err := checkExecutable(candidate, directory)
		if err == nil {
			return candidate, nil
		}
		// A file that cannot be started is a better explanation than one that does not exist.
		if result == errNotInPath && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, unix.ENOTDIR) {
			result = err
		}
	}
	return "", result
}

// checkExecutable returns the reason if a file is not a program. The path can be relative to the directory.
func checkExecutable(path, directory string) error {
	if !filepath.IsAbs(path) {
		path = filepath.Join(directory, path)
	}
	info, err := os.Stat(path)
	switch {
	case err != nil:
		return err
	case info.IsDir():
		return &fs.PathError{Op: "exec", Path: path, Err: unix.EISDIR}
	case info.Mode()&0o111 == 0:
		return &fs.PathError{Op: "exec", Path: path, Err: unix.EACCES}
	default:
		return nil
	}
}
