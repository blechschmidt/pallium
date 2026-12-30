package netstack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/logging"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	role = "netstack"
	// startTimeout limits how long the process needs to start.
	startTimeout = 30 * time.Second
	// finishTimeout limits how long the process still passes on data at the end.
	finishTimeout = 10 * time.Second
	// idleInterval is the time between two checks whether there are packets that the stack has not processed yet.
	idleInterval = 2 * time.Millisecond
	// stopGrace is the time that the process has to end.
	stopGrace = finishTimeout + time.Second

	// removedStatus is the exit status if the device does not exist any more.
	removedStatus = 3
)

func init() {
	reexec.Register(role, func([]string) int {
		switch err := run(); err {
		case nil:
			return 0
		case errRemoved: // This is normal at the end of a session. The other process knows whether the user needs a message.
			return removedStatus
		default:
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 1
		}
	})
}

// errRemoved is the reason for the end if the device does not exist any more.
var errRemoved = errors.New("the network interface of the user-mode network stack does not exist any more")

// The following types are messages between the current process and that of the stack.
type (
	startRequest struct {
		Config   Config
		LogLevel slog.Level
	}
	startResponse struct {
		Error *ipc.Error `json:",omitempty"`
	}
)

// Process is a stack that runs in a process of its own.
type Process struct {
	process *sysutil.Process
}

// Options says how the process of a stack starts.
type Options struct {
	// Root says that the current process has root privileges on the host. The stack then runs as another user.
	Root bool
	// Launch starts the process in the network namespace from which it opens its connections. The default is
	// [sysutil.Start], which uses that of the current process.
	Launch func(*exec.Cmd) (*sysutil.Process, error)
	// Quiet hides warnings.
	Quiet bool
}

// Start starts a stack for a TUN device, and waits until it is ready. The context applies only to the start. The caller
// can close the device afterwards, so that it disappears together with the stack.
//
// The process has as few privileges as possible, because it processes packets from untrusted programs.
func Start(ctx context.Context, device *os.File, config Config, options Options, cleanup *sysutil.Cleanup) (*Process, error) {
	p, err := start(ctx, device, config, options, cleanup)
	if err != nil {
		return nil, fmt.Errorf("cannot start the user-mode network stack: %w", err)
	}
	return p, nil
}

func start(ctx context.Context, device *os.File, config Config, options Options, cleanup *sysutil.Cleanup) (*Process, error) {
	conn, file, err := ipc.Pair()
	if err != nil {
		return nil, err
	}
	defer file.Close()
	defer conn.Close()
	cmd := reexec.Command(role)
	cmd.ExtraFiles = []*os.File{file}
	cmd.Dir, cmd.Stderr = "/", os.Stderr
	cmd.Env = []string{} // Otherwise, it would contain that of root.
	if zone, ok := os.LookupEnv("TZ"); ok {
		cmd.Env = append(cmd.Env, "TZ="+zone) // The time in messages must fit to that in all others.
	}
	if options.Root {
		var capabilities []uintptr
		if config.Mark != 0 {
			capabilities = append(capabilities, unix.CAP_NET_ADMIN)
		}
		if err := reexec.RunAs(cmd, security.LeastPrivilegedUser(), capabilities...); err != nil {
			return nil, err
		}
	}
	launch, level := sysutil.Start, logging.CurrentLevel()
	if options.Launch != nil {
		launch = options.Launch
	}
	if options.Quiet {
		level = max(level, slog.LevelError)
	}
	process, err := launch(cmd)
	if err != nil {
		return nil, err
	}
	file.Close() // Otherwise, the end of the process would go unnoticed.
	cleanup.Add(func() error { return process.Stop(stopGrace) })

	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, func() { conn.SetReceiveDeadline(time.Now()) })()
	if err := conn.Send(startRequest{Config: config, LogLevel: level}, device); err != nil {
		return nil, err
	}
	var response startResponse
	_, err = conn.Receive(&response, 0)
	switch {
	case ctx.Err() != nil:
		return nil, context.Cause(ctx)
	case err == io.EOF:
		return nil, (&Process{process}).Wait()
	case err != nil:
		return nil, err
	}
	return &Process{process}, response.Error.Err()
}

// PID returns the process ID.
func (p *Process) PID() int { return p.process.PID() }

// Done returns a channel that is closed when the process has ended. This is not supposed to happen.
func (p *Process) Done() <-chan struct{} { return p.process.Done() }

// Wait waits until the process has ended, and returns the reason. It never returns nil.
func (p *Process) Wait() error {
	const message = "the user-mode network stack has ended"
	err := p.process.Wait()
	if err == nil {
		return errors.New(message)
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == removedStatus {
		return errRemoved
	}
	return fmt.Errorf(message+": %w", err)
}

// run is the main function of the process. It returns nil after a request to end.
func run() error {
	end := make(chan os.Signal, 1)
	signal.Notify(end, unix.SIGTERM)
	// Other processes of the user nobody must not be able to read the memory of this one.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	conn, err := ipc.Inherited()
	if err != nil {
		return err
	}
	var request startRequest
	files, err := conn.Receive(&request, 1)
	if err != nil {
		return err
	}
	if len(files) != 1 {
		return errors.New("the first message does not contain the network device")
	}
	device := files[0]
	defer device.Close() // Without a reference to the file, Go would close it while the stack uses it.
	logging.SetUp(request.LogLevel)
	// Parts of gVisor have a reference to this logger, so a new one would not receive their messages.
	log.Log().Emitter = libraryLog{}
	s, err := serve(device, request.Config)
	if err := conn.Send(startResponse{Error: ipc.NewError(err)}); errors.Is(err, unix.EPIPE) {
		return nil // The other process does not wait any more, for example because of Ctrl+C.
	} else if err != nil {
		return err
	}
	conn.Close()
	if err != nil {
		return nil // The other process tells the user about it.
	}
	select {
	case <-end:
		s.finish()
		return nil
	case err := <-s.removed:
		slog.Debug("cannot read from the network device", "error", err)
		s.finish()
		return errRemoved
	}
}

// server is a running stack with its device.
type server struct {
	stack  *netStack
	device *device
	// removed gets the reason when the device does not exist any more.
	removed <-chan error
}

// finish passes on what the programs have sent before their end. The stack has already confirmed the receipt of it. The
// end of the process interrupts all connections that are not complete by then.
func (s *server) finish() {
	ctx, cancel := context.WithTimeout(context.Background(), finishTimeout)
	defer cancel()
	sysutil.WaitFor(ctx, idleInterval, s.device.idle)
	sysutil.WaitFor(ctx, idleInterval, s.stack.deliveries.complete)
	if !s.stack.uploads.Complete(ctx) {
		slog.Warn("Servers have not received everything that the programs have sent.")
	}
}

// serve starts a stack for a TUN device.
func serve(file *os.File, config Config) (*server, error) {
	config.DNS = withNumericZone(config.DNS)
	if err := config.check(); err != nil {
		return nil, err
	}
	link, err := newDevice(file, config.MTU)
	if err != nil {
		return nil, err
	}
	s, err := newStack(link, config)
	if err != nil {
		return nil, err
	}
	removed := make(chan error, 1)
	go func() { removed <- link.receive() }()
	return &server{stack: s, device: link, removed: removed}, nil
}

// check makes sure that the host permits the settings of its sockets. Otherwise, all connections would fail.
func (c Config) check() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	defer unix.Close(fd)
	return c.setOptions(fd, "udp4")
}

// withNumericZone replaces the name of a network interface in an address by its index, which system calls need.
func withNumericZone(address netip.AddrPort) netip.AddrPort {
	link, err := net.InterfaceByName(address.Addr().Zone())
	if err != nil {
		return address
	}
	return netip.AddrPortFrom(address.Addr().WithZone(strconv.Itoa(link.Index)), address.Port())
}

// libraryLog passes messages of gVisor on. Programs can cause even the warnings among them.
type libraryLog struct{}

// Emit implements [log.Emitter].
func (libraryLog) Emit(_ int, _ log.Level, _ time.Time, format string, args ...any) {
	slog.Debug(fmt.Sprintf(format, args...))
}
