package netns

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// relaySize is the number of bytes that a relay passes on at once.
const relaySize = 64 << 10

// outputGrace is the time that the rest of the output of a program has, see [awaitOutput].
const outputGrace = time.Second

// multiplexer is the device number of /dev/ptmx. Whoever opens it gets a new terminal.
var multiplexer = unix.Mkdev(5, 2)

// stdio contains the standard files of a program that runs on gVisor. gVisor can use files of the host, but not all of them as
// they are:
//
//   - It does not know the current position in a file. What a program writes to a file would replace what is already there, and
//     standard error would replace standard output if both go to the same file.
//   - It changes a setting of pipes and terminals that other processes share, which could then fail to read or write.
//   - When a program closes a Unix socket, it ends the connection, even if other processes still use it. It does not support
//     other types of connections.
//
// In these cases, the program gets another file, and relays pass on the data if necessary.
type stdio struct {
	files []*os.File
	// position is where the program has to start reading if the standard input is a regular file, and nil otherwise.
	position *int64
	// joined says that standard output and standard error are the same file.
	joined bool

	input *os.File // the same file as the standard input if there is a position
	in    *inputRelay
	out   []*outputRelay
}

// newStdio returns replacements for the standard input, output and error. Both have to be closed.
func newStdio(files []*os.File) (_ *stdio, err error) {
	s := new(stdio)
	defer func() {
		if err != nil {
			s.close()
			err = errors.Join(err, s.finish(nil))
		}
	}()
	s.files = make([]*os.File, standardFiles)
	if s.files[0], err = s.replaceInput(files[0]); err != nil {
		return nil, err
	}
	if s.files[1], err = s.replaceOutput(files[1]); err != nil {
		return nil, err
	}
	if s.joined = isSame(files[1], files[2]); s.joined {
		s.files[2], err = duplicate(s.files[1])
	} else {
		s.files[2], err = s.replaceOutput(files[2])
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// isSame says whether it makes no difference to which of the files a program writes.
func isSame(a, b *os.File) bool {
	infoA, errA := a.Stat()
	infoB, errB := b.Stat()
	if errA != nil || errB != nil || !os.SameFile(infoA, infoB) {
		return false
	}
	flagsA, errA := unix.FcntlInt(a.Fd(), unix.F_GETFL, 0) // for example whether the program appends to the file
	flagsB, errB := unix.FcntlInt(b.Fd(), unix.F_GETFL, 0)
	return errA == nil && errB == nil && flagsA == flagsB
}

func (s *stdio) replaceInput(file *os.File) (*os.File, error) {
	if own, err := reopen(file); err == nil {
		return own, nil
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().IsRegular() {
		if position, err := file.Seek(0, io.SeekCurrent); err == nil {
			if s.input, err = duplicate(file); err != nil {
				return nil, err
			}
			s.position = &position
			return duplicate(file)
		}
	}
	relay, own, err := newInputRelay(file)
	s.in = relay
	return own, err
}

func (s *stdio) replaceOutput(file *os.File) (*os.File, error) {
	if own, err := reopen(file); err == nil {
		return own, nil
	}
	relay, own, err := newOutputRelay(file)
	if err == nil {
		s.out = append(s.out, relay)
	}
	return own, err
}

// close closes the files for the program. This is necessary as soon as the program has got them.
func (s *stdio) close() { closeAll(s.files) }

// finish has to be called when the program has ended. It passes on the rest of the output, and returns the error if this has
// failed. The position is the one at which the program has stopped reading. It can be nil.
func (s *stdio) finish(position *int64) error {
	if s.in != nil {
		s.in.end()
	}
	if s.input != nil {
		if position != nil {
			s.input.Seek(*position, io.SeekStart) // The next program can continue there.
		}
		s.input.Close()
	}
	return finishAll(s.out)
}

// reopen returns a file that is independent of the given one, but leads to the same pipe or device. It fails for all other
// types of files, and without the permission to open the file.
func reopen(file *os.File) (*os.File, error) {
	var status unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &status); err != nil {
		return nil, err
	}
	kind := status.Mode & unix.S_IFMT
	if kind != unix.S_IFIFO && (kind != unix.S_IFCHR || uint64(status.Rdev) == multiplexer) {
		return nil, fs.ErrInvalid
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return nil, err
	}
	// O_NONBLOCK keeps the system call from waiting for the other end of a named pipe. The program must not inherit it.
	fd, err := unix.Open(sysutil.DescriptorPath(file), flags&unix.O_ACCMODE|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), file.Name()), nil
}

// duplicate returns a second descriptor for the same open file.
func duplicate(file *os.File) (*os.File, error) {
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, os.NewSyscallError("fcntl", err)
	}
	return os.NewFile(uintptr(fd), file.Name()), nil
}

// outputRelay writes what a program has written to a pipe to a file.
type outputRelay struct {
	pipe, file *os.File
	done       chan struct{} // is closed when nothing more can follow

	mu  sync.Mutex // is held from reading a part until it has been written
	err error
}

func newOutputRelay(file *os.File) (_ *outputRelay, own *os.File, err error) {
	if file, err = duplicate(file); err != nil {
		return nil, nil, err
	}
	pipe, own, err := os.Pipe()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	r := &outputRelay{pipe: pipe, file: file, done: make(chan struct{})}
	go r.run()
	return r, own, nil
}

// run passes on the output until no process can write any more. If the program has started others, that is later than its own
// end.
func (r *outputRelay) run() {
	defer close(r.done)
	defer r.file.Close()
	defer r.pipe.Close() // If the file does not accept the output, the program notices this.
	conn, err := r.pipe.SyscallConn()
	if err != nil {
		return
	}
	conn.Read(func(fd uintptr) bool {
		for {
			if n, err := r.pass(int(fd)); err != nil || n == 0 {
				return err != unix.EAGAIN
			}
		}
	})
}

// pass passes on the next part of the output and returns its size. At the end, this is 0. The error is EAGAIN if the program has
// not written anything more so far.
func (r *outputRelay) pass(fd int) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return 0, r.err
	}
	part := make([]byte, relaySize)
	n, err := unix.Read(fd, part)
	for err == unix.EINTR {
		n, err = unix.Read(fd, part)
	}
	if err != nil {
		return 0, err
	}
	r.err = r.write(part[:n])
	if cause := (*fs.PathError)(nil); errors.As(r.err, &cause) {
		r.err = cause.Err // Nobody knows the name of the file.
	}
	return n, r.err
}

// write also works if another process has changed the file so that writing does not wait until there is space.
func (r *outputRelay) write(part []byte) error {
	for {
		n, err := r.file.Write(part)
		if part = part[n:]; !errors.Is(err, unix.EAGAIN) {
			return err
		}
		if _, err := unix.Poll([]unix.PollFd{{Fd: int32(r.file.Fd()), Events: unix.POLLOUT}}, -1); err != nil && err != unix.EINTR {
			return err
		}
	}
}

// finish passes on everything that the program has written before its end.
func (r *outputRelay) finish() error {
	if conn, err := r.pipe.SyscallConn(); err == nil {
		conn.Control(func(fd uintptr) { // It fails if the relay has already ended.
			// Other processes can go on writing, so that the pipe never becomes empty. The program has not left more than its size.
			left, err := unix.FcntlInt(fd, unix.F_GETPIPE_SZ, 0)
			for n := 0; err == nil && left > 0; left -= n {
				if n, err = r.pass(int(fd)); n == 0 {
					break
				}
			}
		})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if errors.Is(r.err, unix.EPIPE) {
		return nil // The program has got a signal or an error, as if it had written to the file itself.
	}
	return r.err
}

func finishAll(relays []*outputRelay) error {
	var errs []error
	for _, relay := range relays {
		errs = append(errs, relay.finish())
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("cannot write the output of the program: %w", err)
	}
	return nil
}

// awaitOutput waits until a function has passed on the rest of the output of a program that has ended. This can take forever if
// nobody reads the output. Hence, it only has a limited time as soon as one of the channels is closed, because the program or the
// session has to end. If the session goes on, the function continues in the background, so the output is not lost.
func awaitOutput(pass func() error, ending, closing <-chan struct{}) error {
	finished := make(chan error, 1)
	go func() { finished <- pass() }()
	select {
	case err := <-finished:
		return err
	case <-ending:
	case <-closing:
	}
	select {
	case err := <-finished:
		return err
	case <-time.After(outputGrace):
		return nil
	}
}

// inputRelay passes on the input of a program through a pipe. It only takes what the program reads, if this is possible. The rest
// remains for other programs, for example if the input is a script from "ssh host sh". Only one program should read at a time.
type inputRelay struct {
	file, pipe *os.File
	kind       inputKind
	stop, wake *os.File // a second pipe, whose only purpose is to end the relay
	done       chan struct{}
}

// inputKind is a type of files.
type inputKind int

const (
	otherInput  inputKind = iota // for example a terminal that belongs to another user
	pipeInput                    // a pipe of another user
	streamInput                  // a connection, but not one that consists of messages
)

func newInputRelay(file *os.File) (_ *inputRelay, own *os.File, err error) {
	r := &inputRelay{done: make(chan struct{})}
	defer func() {
		if err != nil {
			closeAll([]*os.File{own, r.file, r.pipe, r.stop, r.wake})
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	switch info.Mode() & fs.ModeType {
	case fs.ModeNamedPipe:
		r.kind = pipeInput
	case fs.ModeSocket:
		if kind, err := unix.GetsockoptInt(int(file.Fd()), unix.SOL_SOCKET, unix.SO_TYPE); err == nil && kind == unix.SOCK_STREAM {
			r.kind = streamInput
		}
	}
	if own, r.pipe, err = os.Pipe(); err != nil {
		return nil, nil, err
	}
	// If a pipe consists of a single page, more can be written to it only when it is empty, so when everything has been read.
	if _, err = unix.FcntlInt(r.pipe.Fd(), unix.F_SETPIPE_SZ, os.Getpagesize()); err != nil {
		return nil, nil, os.NewSyscallError("fcntl", err)
	}
	if r.stop, r.wake, err = os.Pipe(); err != nil {
		return nil, nil, err
	}
	if r.file, err = duplicate(file); err != nil {
		return nil, nil, err
	}
	go r.run()
	return r, own, nil
}

func (r *inputRelay) run() {
	defer close(r.done)
	defer r.pipe.Close() // so that the program notices the end of the input
	defer r.file.Close()
	part := make([]byte, relaySize)
	for r.waitFor(r.file, unix.POLLIN) {
		n, err := r.pass(part)
		if err == unix.EINTR || err == unix.EAGAIN { // Another process has been faster.
			continue
		}
		if err != nil || n == 0 {
			return
		}
		more := r.waitFor(r.pipe, unix.POLLOUT)
		if r.kind != otherInput {
			left, err := unix.IoctlGetInt(int(r.pipe.Fd()), unix.TIOCINQ)
			for n -= left; err == nil && n > 0; {
				var removed int
				if removed, err = readAvailable(int(r.file.Fd()), part[:n]); removed == 0 {
					break
				}
				n -= removed
			}
		}
		if !more {
			return
		}
	}
}

// waitFor waits for an event of a file. The result is false if the program does not need any more input, because it has ended or
// closed its standard input.
func (r *inputRelay) waitFor(file *os.File, event int16) bool {
	files := []unix.PollFd{
		{Fd: int32(file.Fd()), Events: event}, {Fd: int32(r.stop.Fd()), Events: unix.POLLIN},
		{Fd: int32(r.pipe.Fd())}, // An error means that no process has the other end any more.
	}
	for {
		if _, err := unix.Poll(files, -1); err != unix.EINTR {
			return err == nil && files[1].Revents == 0 && files[2].Revents&unix.POLLERR == 0
		}
	}
}

// pass writes the next part of the input to the pipe, which is empty, and returns its size. At the end of the input, this is 0. The
// error is EAGAIN if there is no input. Unless the kind is otherInput, the part also remains in the file.
func (r *inputRelay) pass(part []byte) (n int, err error) {
	fd := int(r.file.Fd())
	switch r.kind {
	case pipeInput:
		n, err := unix.Tee(fd, int(r.pipe.Fd()), len(part), unix.SPLICE_F_NONBLOCK)
		return int(n), err
	case streamInput:
		n, _, err = unix.Recvfrom(fd, part[:os.Getpagesize()], unix.MSG_PEEK|unix.MSG_DONTWAIT)
	default:
		n, err = readAvailable(fd, part)
	}
	if err == nil && n > 0 {
		_, err = r.pipe.Write(part[:n])
	}
	return n, err
}

// readAvailable reads from a file without waiting if the kernel supports this. The setting O_NONBLOCK would also affect other
// processes.
func readAvailable(fd int, part []byte) (int, error) {
	n, _, err := unix.Recvfrom(fd, part, unix.MSG_DONTWAIT)
	if err != unix.ENOTSOCK {
		return n, err
	}
	const atPosition = -1
	n, err = unix.Preadv2(fd, [][]byte{part}, atPosition, unix.RWF_NOWAIT)
	if err == unix.EOPNOTSUPP || err == unix.ENOSYS { // before Linux 6.4 for pipes
		return unix.Read(fd, part)
	}
	return n, err
}

// end ends the relay.
func (r *inputRelay) end() {
	r.wake.Close()
	r.pipe.SetWriteDeadline(time.Now())
	<-r.done
	r.stop.Close()
}
