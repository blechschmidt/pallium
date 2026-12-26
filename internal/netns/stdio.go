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
)

// relaySize is the number of bytes that a relay passes on at once.
const relaySize = 64 << 10

// multiplexer is the device number of /dev/ptmx. Whoever opens it gets a new terminal.
var multiplexer = unix.Mkdev(5, 2)

// stdio contains the standard files of a program that runs on gVisor. gVisor can use files of the host, but not all of them as
// they are:
//
//   - It does not know the current position in a file. What a program writes to a file would replace what is already there, and
//     standard error would replace standard output if both go to the same file.
//   - It changes a setting of pipes and terminals that other processes share, which could then fail to read or write.
//   - It does not support all types of files, for example network connections.
//
// In these cases, the program gets another file, and relays pass on the data if necessary.
type stdio struct {
	files []*os.File
	// position is where the program has to start reading if the standard input is a regular file, and nil otherwise.
	position *int64
	// joined says that standard output and standard error are the same file.
	joined bool

	input  *os.File // the original file, if something has to happen with it at the end
	socket bool     // whether gVisor changes the setting of input
	in     *inputRelay
	out    []*outputRelay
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
			s.position = &position
		}
	}
	// A relay would take away input that the program does not need, for example the rest of a script from "ssh host sh".
	s.socket = isUnixSocket(file) && isBlocking(file)
	if s.position != nil || s.socket {
		if s.input, err = duplicate(file); err != nil {
			return nil, err
		}
	}
	if s.input != nil || isUnixSocket(file) {
		return duplicate(file)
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
		if s.socket {
			unix.SetNonblock(int(s.input.Fd()), false)
		}
		if s.position != nil && position != nil {
			s.input.Seek(*position, io.SeekStart) // The next program can continue there.
		}
		s.input.Close()
	}
	return finishAll(s.out)
}

// isBlocking says whether reading from a file waits for data. All processes that have inherited the file share this setting.
func isBlocking(file *os.File) bool {
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	return err == nil && flags&unix.O_NONBLOCK == 0
}

func isUnixSocket(file *os.File) bool {
	domain, err := unix.GetsockoptInt(int(file.Fd()), unix.SOL_SOCKET, unix.SO_DOMAIN)
	return err == nil && domain == unix.AF_UNIX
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
	fd, err := unix.Open(descriptorPath(file), flags&unix.O_ACCMODE|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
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
	_, r.err = r.file.Write(part[:n])
	if cause := (*fs.PathError)(nil); errors.As(r.err, &cause) {
		r.err = cause.Err // Nobody knows the name of the file.
	}
	return n, r.err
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

// inputRelay writes what it reads from a file to a pipe, from which a program reads it.
type inputRelay struct {
	file, pipe *os.File
	stop, wake *os.File // a second pipe, whose only purpose is to end the relay
	done       chan struct{}
}

func newInputRelay(file *os.File) (_ *inputRelay, own *os.File, err error) {
	r := &inputRelay{done: make(chan struct{})}
	defer func() {
		if err != nil {
			closeAll([]*os.File{own, r.file, r.pipe, r.stop, r.wake})
		}
	}()
	if own, r.pipe, err = os.Pipe(); err != nil {
		return nil, nil, err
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
	fd, stop := int32(r.file.Fd()), int32(r.stop.Fd())
	part := make([]byte, relaySize)
	for {
		// If the relay simply waited in the system call read, it could take input away from others after the end of the program.
		files := []unix.PollFd{{Fd: fd, Events: unix.POLLIN}, {Fd: stop, Events: unix.POLLIN}}
		if _, err := unix.Poll(files, -1); err == unix.EINTR {
			continue
		} else if err != nil || files[1].Revents != 0 {
			return
		}
		n, err := unix.Read(int(fd), part)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil || n == 0 {
			return
		}
		if _, err := r.pipe.Write(part[:n]); err != nil {
			return
		}
	}
}

// end ends the relay.
func (r *inputRelay) end() {
	r.wake.Close()
	r.pipe.SetWriteDeadline(time.Now())
	<-r.done
	r.stop.Close()
	r.file.Close()
}
