package netns

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/terminal"
)

const (
	// programGrace is the time that programs have to end after SIGTERM.
	programGrace = 2 * time.Second
	// defaultPath is used if a program has no PATH, as in the C library.
	defaultPath = "/bin:/usr/bin"
)

// server is the part of the init process that starts programs and collects ended processes.
//
// The process must not start other processes in any other way, for example with os/exec, because the server collects
// all of them.
type server struct {
	userNamespace bool
	reports       sync.WaitGroup // the clients that have to be told that their program has ended

	// mu keeps the server from collecting processes while one is being started. The standard library collects the process
	// itself if the start fails. It also makes sure that a signal cannot hit a new process with the same ID.
	mu       sync.Mutex
	programs map[int]*runningProgram
	ending   bool // whether no more programs can be started
}

type runningProgram struct {
	pid    int
	done   chan struct{}
	status unix.WaitStatus // valid when done is closed
}

func newServer(userNamespace bool) *server {
	s := &server{userNamespace: userNamespace, programs: make(map[int]*runningProgram)}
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
	program, controller, err := s.start(request, files)
	closeAll(files)
	if err != nil {
		conn.Send(programResponse{Error: ipc.NewError(err)})
		return
	}
	defer s.reports.Done()
	if controller != nil {
		// Without closing it here, the program would not notice that the client has closed the terminal.
		err = conn.Send(programResponse{Started: program.pid}, controller)
		controller.Close()
	} else {
		err = conn.Send(programResponse{Started: program.pid})
	}
	if err != nil {
		s.end(program)
		return
	}
	go func() {
		for {
			var request signalRequest
			if _, err := conn.Receive(&request, 0); err != nil {
				s.end(program)
				return
			}
			s.signal(program, request.Signal)
		}
	}()
	<-program.done
	status := syscall.WaitStatus(program.status)
	conn.Send(programResponse{Exited: &status})
}

// start starts a program. If the client has requested a terminal, start also returns its controller.
func (s *server) start(request programRequest, files []*os.File) (_ *runningProgram, controller *os.File, err error) {
	args, env := ipc.Convert[string](request.Args), ipc.Convert[string](request.Env)
	directory := string(request.Dir)
	if directory == "" {
		directory = "/"
	}
	if len(args) == 0 {
		return nil, nil, errors.New("cannot start a program without a name")
	}
	if request.Terminal == nil && len(files) < standardFiles {
		return nil, nil, fmt.Errorf("cannot start %s: standard input, output or error is missing", args[0])
	}
	// If the kernel does not find the directory, the error looks as if the program does not exist.
	if info, err := os.Stat(directory); err != nil {
		return nil, nil, fmt.Errorf("cannot change to the working directory: %w", err)
	} else if !info.IsDir() {
		return nil, nil, &fs.PathError{Op: "cannot change to the working directory", Path: directory, Err: unix.ENOTDIR}
	}
	path, err := lookPath(args[0], env, directory)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot start %s: %w", args[0], err)
	}

	attributes := &syscall.SysProcAttr{Setsid: true}
	if request.User != nil {
		s.setUser(attributes, *request.User)
	}
	var terminalController *os.File
	if request.Terminal != nil {
		var programTerminal *os.File
		if terminalController, programTerminal, err = terminal.Open(*request.Terminal); err != nil {
			return nil, nil, err
		}
		defer programTerminal.Close()
		defer func() {
			if err != nil {
				terminalController.Close()
			}
		}()
		if attributes.Credential != nil {
			// Some programs open the terminal by its name.
			if err := programTerminal.Chown(int(attributes.Credential.Uid), -1); err != nil {
				return nil, nil, err
			}
		}
		attributes.Setctty = true // Ctty is 0, which is standard input.
		files = append([]*os.File{programTerminal, programTerminal, programTerminal}, files...)
	}
	fds := make([]uintptr, len(files))
	for i, file := range files {
		fds[i] = file.Fd()
	}
	program, err := s.fork(path, args, &syscall.ProcAttr{Dir: directory, Env: env, Files: fds, Sys: attributes},
		func() error { return prepareThread(request) })
	runtime.KeepAlive(files)
	if errors.Is(err, unix.ENOENT) { // lookPath has found the program itself.
		err = fmt.Errorf("its interpreter or dynamic linker is missing: %w", err)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("cannot start %s: %w", path, err)
	}
	return program, terminalController, nil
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
// thread has to end afterwards.
func prepareThread(request programRequest) error {
	if request.NoNewPrivileges {
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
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
	return nil
}

// fork starts a program on a thread for which the given function has been called.
func (s *server) fork(path string, args []string, attributes *syscall.ProcAttr, prepare func() error) (*runningProgram, error) {
	program := &runningProgram{done: make(chan struct{})}
	result := make(chan error)
	go func() {
		result <- func() error {
			runtime.LockOSThread() // Without a call of UnlockOSThread, the thread ends together with the goroutine.
			if err := prepare(); err != nil {
				return err
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.ending {
				return errInitEnded
			}
			pid, err := syscall.ForkExec(path, args, attributes)
			if err != nil {
				return err
			}
			program.pid = pid
			s.programs[pid] = program
			s.reports.Add(1)
			return nil
		}()
	}()
	if err := <-result; err != nil {
		return nil, err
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
		}
	}
}

// signal sends a signal to the process group of a program, unless the program has already ended.
func (s *server) signal(program *runningProgram, signal syscall.Signal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.programs[program.pid] == program {
		unix.Kill(-program.pid, signal) // Invalid signals have no effect.
	}
}

// end ends the process group of a program whose client has disappeared.
func (s *server) end(program *runningProgram) {
	s.signal(program, unix.SIGTERM)
	s.signal(program, unix.SIGCONT) // A stopped program would not notice the first signal.
	select {
	case <-program.done:
	case <-time.After(programGrace):
		s.signal(program, unix.SIGKILL)
	}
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
