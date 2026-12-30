package netns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/terminal"
)

const (
	standardFiles = 3
	// maxProgramFiles is the limit of the kernel for a single message.
	maxProgramFiles = 253
)

// errInitEnded is the reason if a connection to an init process ends unexpectedly.
var errInitEnded = errors.New("the namespaces do not exist any more")

// Program describes a program that an init process starts.
type Program struct {
	// Args are the name of the program and its arguments. A name without a slash is looked up in the PATH of Env, as it is
	// in the namespaces.
	Args []string
	// Env contains the whole environment in the form name=value.
	Env []string
	// Dir is the working directory. If it is empty, the program starts in the root directory.
	Dir string
	// OptionalDir makes the program start in the root directory, too, if Dir does not exist in the namespaces or the user has no
	// access to it.
	OptionalDir bool
	// User is the user who runs the program. If it is nil, that is root.
	User *User
	// NoNewPrivileges prevents the program from getting more privileges than it has, for example through sudo.
	NoNewPrivileges bool
	// Umask contains the permissions that new files of the program do not get. If it is nil, the program has the umask of
	// the init process, which comes from the user who has started the session.
	Umask *int

	// Terminal is the size of a new terminal for standard input, output and error. If it is nil, there is none.
	Terminal *terminal.Size
	// Stdin, Stdout and Stderr are used if there is no terminal. Files that are nil are replaced by /dev/null.
	Stdin, Stdout, Stderr *os.File
	// ExtraFiles are further files, starting with file descriptor 3. In contrast to the standard files, gVisor gets them as they
	// are, with all consequences that the type stdio prevents.
	ExtraFiles []*os.File

	// socket replaces the program, see [Namespace.ServeOnGuest].
	socket *GuestSocket
}

// User is the identity of a program.
type User struct {
	UID, GID int
	// Groups are the supplementary groups. Without root privileges, they cannot be changed and have no effect.
	Groups []int
}

// UserOf returns the identity of a user of the system, with all of their groups.
func UserOf(entry *user.User) (*User, error) {
	groups, err := entry.GroupIds()
	if err != nil {
		return nil, err
	}
	var ids []int
	for _, text := range append([]string{entry.Uid, entry.Gid}, groups...) {
		id, err := strconv.Atoi(text)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return &User{UID: ids[0], GID: ids[1], Groups: slices.Compact(slices.Sorted(slices.Values(ids[1:])))}, nil
}

// The following types are messages between the client that starts a program and the init process.
type (
	// programRequest is the first message of a client. The standard files, unless there is a terminal, and the extra files
	// are attached to it.
	programRequest struct {
		Args            []ipc.Bytes
		Env             []ipc.Bytes
		Dir             ipc.Bytes
		OptionalDir     bool
		User            *User
		NoNewPrivileges bool
		Umask           *int
		Terminal        *terminal.Size
		Socket          *socketInstruction `json:",omitempty"`

		// ownTerminal says that the standard files are a terminal that belongs to the program. Clients cannot set it.
		ownTerminal bool
	}

	// socketInstruction is a GuestSocket. The request does not need anything else then, except for the user.
	socketInstruction struct{ Path, Target ipc.Bytes }

	// signalRequest is any further message of a client.
	signalRequest struct {
		Signal syscall.Signal
	}

	// programResponse is a message of the init process. It contains exactly one of Started, Error and Exited.
	programResponse struct {
		// Started is the process ID in the namespaces. If the program has a terminal, its controller is attached.
		Started int `json:",omitempty"`
		// Dir is the working directory of the program. It belongs to Started.
		Dir ipc.Bytes `json:",omitempty"`
		// Error is the reason why the program could not be started, or why its status is not known.
		Error *ipc.Error `json:",omitempty"`
		// Exited is the wait status. No further message follows.
		Exited *syscall.WaitStatus `json:",omitempty"`
		// Position is where the program has stopped reading from a regular file as its standard input. It belongs to Exited. Only
		// programs on gVisor need it.
		Position *int64 `json:",omitempty"`
	}
)

func exited(status syscall.WaitStatus) programResponse { return programResponse{Exited: &status} }

// Process is a program in a set of namespaces.
type Process struct {
	// PID is the process ID in the namespaces.
	PID int
	// Dir is the directory in which the program has started.
	Dir string
	// Terminal is the controller of the terminal, if the program has one. It is closed by Close.
	Terminal *os.File

	conn *ipc.Conn
	done chan struct{}
	// The following fields are valid when done is closed.
	status   syscall.WaitStatus
	position *int64 // see programResponse
	err      error
}

// startProgram starts a program through a connection to an init process, and closes the connection if that fails. The
// context applies only to the start.
func startProgram(ctx context.Context, conn *ipc.Conn, program Program) (*Process, error) {
	files, closeFiles, err := program.files()
	if err != nil {
		conn.Close()
		return nil, err
	}
	defer closeFiles()
	request := programRequest{
		Args: ipc.Convert[ipc.Bytes](program.Args), Env: ipc.Convert[ipc.Bytes](program.Env), Dir: ipc.Bytes(program.Dir),
		OptionalDir: program.OptionalDir, User: program.User, NoNewPrivileges: program.NoNewPrivileges, Umask: program.Umask, Terminal: program.Terminal,
	}
	if socket := program.socket; socket != nil {
		request.Socket = &socketInstruction{ipc.Bytes(socket.Path), ipc.Bytes(socket.Target)}
	}
	return requestProgram(ctx, conn, request, files, program.Terminal != nil)
}

// requestProgram is the part of startProgram that communicates with the other process. The last argument says whether this
// process has to send the controller of a terminal.
func requestProgram(ctx context.Context, conn *ipc.Conn, request any, files []*os.File, terminal bool) (_ *Process, err error) {
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	// The connection could be to a process that does not answer.
	stop := context.AfterFunc(ctx, func() { conn.SetReceiveDeadline(time.Now()) })
	defer stop()
	if err := conn.Send(request, files...); errors.Is(err, syscall.EPIPE) {
		return nil, errInitEnded
	} else if err != nil {
		return nil, err
	}
	var response programResponse
	received, err := conn.Receive(&response, 1)
	switch {
	case ctx.Err() != nil:
		err = context.Cause(ctx)
	case err == io.EOF:
		err = errInitEnded
	case err != nil:
	case response.Error != nil:
		err = response.Error
	case (len(received) == 1) != terminal:
		err = errors.New("the init process has sent an invalid answer")
	}
	if err != nil {
		closeAll(received)
		return nil, err
	}
	if !stop() { // Otherwise, the deadline remains.
		closeAll(received)
		return nil, context.Cause(ctx)
	}
	p := &Process{PID: response.Started, Dir: string(response.Dir), conn: conn, done: make(chan struct{})}
	if terminal {
		p.Terminal = received[0]
	}
	go p.wait()
	return p, nil
}

// files returns the files that are attached to the request.
func (p Program) files() (files []*os.File, closeFiles func(), err error) {
	closeFiles = func() {}
	if p.Terminal == nil {
		files = []*os.File{p.Stdin, p.Stdout, p.Stderr}
		for i, file := range files {
			if file != nil {
				continue
			}
			null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
			if err != nil {
				return nil, nil, err
			}
			previous := closeFiles
			closeFiles = func() { null.Close(); previous() }
			files[i] = null
		}
	}
	files = append(files, p.ExtraFiles...)
	if len(files) > maxProgramFiles {
		closeFiles()
		return nil, nil, fmt.Errorf("cannot pass %d files to a program", len(files))
	}
	return files, closeFiles, nil
}

func (p *Process) wait() {
	defer close(p.done)
	var response programResponse
	_, err := p.conn.Receive(&response, 0)
	switch {
	case err == io.EOF:
		p.err = errInitEnded
	case err != nil:
		p.err = err
	case response.Error != nil:
		p.err = response.Error
	case response.Exited == nil:
		p.err = errors.New("the init process has sent an invalid answer")
	default:
		p.status, p.position = *response.Exited, response.Position
	}
}

// Done returns a channel that is closed when the program has ended.
func (p *Process) Done() <-chan struct{} { return p.done }

// Wait waits until the program has ended and returns its status. An error means that the status is unknown, for example
// because the namespaces were removed.
func (p *Process) Wait() (syscall.WaitStatus, error) {
	<-p.done
	return p.status, p.err
}

// Signal sends a signal to the process group of the program. It has no effect if the program has already ended.
func (p *Process) Signal(signal syscall.Signal) error {
	err := p.conn.Send(signalRequest{Signal: signal})
	if errors.Is(err, syscall.EPIPE) {
		return nil
	}
	return err
}

// Close ends the program if it still runs, and releases all resources. It does not wait for the end of the program.
func (p *Process) Close() error {
	err := p.conn.Close()
	if p.Terminal != nil {
		err = errors.Join(err, p.Terminal.Close())
	}
	return err
}

func closeAll(files []*os.File) {
	for _, file := range files {
		file.Close()
	}
}
