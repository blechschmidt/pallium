package netns

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
)

// These roles run on gVisor instead of on the kernel of the host.
const (
	guestInitRole    = "guest-init"
	guestProgramRole = "guest-program"
)

// connectionFile is the file descriptor of the connection to the init process of the set, which runs on the host.
const connectionFile = 3

// guestFile returns the file descriptor of a file of a program in its wrapper. runsc makes the user of the program the owner of
// the standard files of the wrapper, so files of the host must not be among them. Only a terminal has to be there, so that
// gVisor can use it as the terminal of the wrapper.
func guestFile(index int, terminal bool) int {
	switch {
	case !terminal:
		return connectionFile + 1 + index
	case index >= connectionFile:
		return index + 1
	default:
		return index
	}
}

func init() {
	for role, run := range map[string]func() error{guestInitRole: runGuestInit, guestProgramRole: runGuestProgram} {
		reexec.Register(role, func([]string) int {
			if err := run(); err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				return 1
			}
			return 0
		})
	}
}

type (
	// guestReady is the only message of the init process on gVisor.
	guestReady struct{}

	// guestRequest is the first message to a wrapper. In contrast to programRequest, no files are attached, because gVisor does
	// not support this for files of the host.
	guestRequest struct {
		Program programRequest
		// UserNamespace and Restrictions have the same meaning as in Config.
		UserNamespace bool
		Restrictions  Restrictions
		// Files is the number of files in addition to the standard files.
		Files int
		// Terminal says that the standard files are the terminal of the program.
		Terminal bool
		// Position is where the program starts to read its standard input, if this is a regular file.
		Position *int64
		// Joined says that standard output and standard error are the same file.
		Joined bool
	}
)

// runGuestInit is the main function of the first process on gVisor. It collects orphaned processes, and ends all processes
// when the connection ends.
func runGuestInit() error {
	if os.Getpid() != 1 {
		return errors.New("this command is for the internal use of pallium")
	}
	conn, err := ipc.Inherited()
	if err != nil {
		return err
	}
	discardSignals()
	s := newServer(false, Restrictions{})
	if err := conn.Send(guestReady{}); err != nil {
		return err
	}
	conn.Receive(new(guestReady), 0) // There is no message.
	endProcesses(func() bool {
		s.collect()
		return otherProcesses() // Those that runsc has started are not children of this process.
	})
	return nil
}

// otherProcesses says whether there is any other process than the init process.
func otherProcesses() bool {
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil && pid != 1 {
			return true
		}
	}
	return false
}

// runGuestProgram is the main function of the wrapper of a program on gVisor. It starts the program in the same way as the init
// process does on the kernel of the host, but only this one.
//
// A program that runs as root on gVisor can control this process. This is not a problem, because the process has no other
// possibilities than the program, and the init process does not trust it.
func runGuestProgram() error {
	conn, err := ipc.Inherited()
	if err != nil {
		return err
	}
	defer conn.Close()
	discardSignals()
	var request guestRequest
	if _, err := conn.Receive(&request, 0); err != nil {
		return err
	}
	files, err := takeFiles(standardFiles+request.Files, request.Terminal)
	if err == nil && request.Terminal {
		// So far, it is the controlling terminal of this process. Only a single session can have it.
		err = unix.IoctlSetInt(int(files[0].Fd()), unix.TIOCNOTTY, 0)
	}
	if err != nil {
		return conn.Send(programResponse{Error: ipc.NewError(err)})
	}
	request.Program.ownTerminal = request.Terminal
	w := &wrapper{server: newServer(request.UserNamespace, request.Restrictions), request: request}
	w.serveRequest(conn, request.Program, files, w.start)
	for _, relay := range w.out {
		<-relay.done // Other processes that the program has started can still write.
	}
	return nil
}

// takeFiles returns the files for the program. This process does not use its standard files itself any more, so that a terminal
// is closed together with those of the program.
func takeFiles(count int, terminal bool) ([]*os.File, error) {
	files := make([]*os.File, count)
	for i := range files {
		files[i] = os.NewFile(uintptr(guestFile(i, terminal)), "inherited file")
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer null.Close()
	for i := range standardFiles {
		if terminal {
			if files[i], err = duplicate(files[i]); err != nil {
				return nil, err
			}
		}
		if err := unix.Dup3(int(null.Fd()), i, 0); err != nil {
			return nil, os.NewSyscallError("dup3", err)
		}
	}
	return files, nil
}

// wrapper starts one program on gVisor. It makes the standard files behave as they do on the kernel of the host.
type wrapper struct {
	*server
	request guestRequest
	input   *os.File // nil unless it is a regular file
	out     []*outputRelay
}

func (w *wrapper) start(request programRequest, files []*os.File) (_ *startedProgram, err error) {
	if socket := request.Socket; socket != nil {
		return w.serveSocket(GuestSocket{Path: string(socket.Path), Target: string(socket.Target)})
	}
	if w.request.Position != nil {
		if _, err := files[0].Seek(*w.request.Position, io.SeekStart); err != nil {
			return nil, err
		}
		if w.input, err = duplicate(files[0]); err != nil {
			return nil, err
		}
	}
	files = slices.Clone(files)
	for i := 1; i < standardFiles; i++ {
		if i == 2 && w.request.Joined {
			files[i], err = duplicate(files[1])
		} else {
			files[i], err = w.replaceOutput(files[i])
		}
		if err != nil {
			return nil, err
		}
		defer files[i].Close()
	}
	started, err := w.server.start(request, files)
	if err != nil {
		return nil, err
	}
	started.program = wrappedProgram{started.program, w}
	return started, nil
}

// replaceOutput returns the file for the output of the program. In contrast to the pipes of the host, those on gVisor end a
// program that writes although nobody reads any more. Many programs rely on this, for example in "yes | head".
func (w *wrapper) replaceOutput(file *os.File) (*os.File, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode()&fs.ModeCharDevice != 0 {
		return duplicate(file)
	}
	relay, own, err := newOutputRelay(file)
	if err == nil {
		w.out = append(w.out, relay)
	}
	return own, err
}

// wrappedProgram is the program that a wrapper has started.
type wrappedProgram struct {
	programControl
	wrapper *wrapper
}

func (p wrappedProgram) wait(ending <-chan struct{}) programResponse {
	response := p.programControl.wait(ending)
	if err := awaitOutput(func() error { return finishAll(p.wrapper.out) }, ending, p.wrapper.closing); err != nil {
		return programResponse{Error: ipc.NewError(err)}
	}
	if input := p.wrapper.input; input != nil {
		if position, err := input.Seek(0, io.SeekCurrent); err == nil {
			response.Position = &position
		}
	}
	return response
}
