package netns

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/signal"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	initRole = "init"
	// endInterval is the time between two checks whether all programs have ended.
	endInterval = 10 * time.Millisecond
	// killTime is the time in which the kernel must be able to end all programs.
	killTime = time.Second
	// maxFile is the size of the largest file that the supervisor can read.
	maxFile = 1 << 20
)

func init() {
	reexec.Register(initRole, func([]string) int {
		if err := runInit(); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 1
		}
		return 0
	})
}

// runInit is the main function of the init process. All threads are in the new namespaces from the beginning.
func runInit() error {
	// The process signals all others at the end, which would be fatal in the PID namespace of the host.
	if os.Getpid() != 1 {
		return errors.New("this command is for the internal use of pallium")
	}
	conn, err := ipc.Inherited()
	if err != nil {
		return err
	}
	discardSignals()

	var request controlRequest
	if _, err := conn.Receive(&request, 0); err != nil {
		return err
	}
	if request.Setup == nil {
		return errors.New("the first message does not contain the configuration")
	}
	if err := setUp(request.Setup); err != nil {
		return conn.Send(controlResponse{Error: ipc.NewError(err)})
	}
	server := newServer(request.Setup.UserNamespace)
	if err := conn.Send(controlResponse{}); err != nil {
		return err
	}
	for {
		var request controlRequest
		files, err := conn.Receive(&request, 1)
		if err != nil { // The supervisor has closed the connection or has ended.
			server.endAll()
			return nil
		}
		var content []byte
		switch {
		case len(files) == 1:
			if client, err := ipc.FromFile(files[0]); err == nil {
				go server.serve(client)
			}
			continue
		case request.Files != nil:
			err = replaceFiles(request.Files)
		case request.Mounts != nil:
			err = performMounts(decodeMounts(request.Mounts), func() error { return nil })
		case request.Separate != nil:
			err = separate(string(request.Separate.Directory), request.Separate.Without)
		case request.Read != "":
			content, err = readFile(string(request.Read))
		default:
			err = errors.New("unknown request")
		}
		if err := conn.Send(controlResponse{Error: ipc.NewError(err), Content: content}); err != nil {
			server.endAll()
			return nil
		}
	}
}

// discardSignals makes all signals have no effect on the current process.
//
// The kernel does the same for an init process if it does not handle a signal, but the Go runtime handles all of them,
// and some would end the process. As the signals are not ignored, but received, the programs that this process starts
// have the default behavior for all signals.
func discardSignals() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals)
	go func() {
		for range signals {
		}
	}()
}

// setUp prepares the namespaces.
func setUp(request *setupRequest) error {
	mounts := decodeMounts(request.Mounts)
	if err := validateMounts(mounts); err != nil {
		return err
	}
	// The host must not see any of the following mounts.
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("cannot separate the mounts from those of the host: %w", err)
	}
	if request.EtcDir != "" {
		if err := mountEtc(string(request.EtcDir), request.UserNamespace); err != nil {
			return fmt.Errorf("cannot create an overlay for %s, which requires Linux 5.11 or later without root privileges: %w",
				etcDirectory, err)
		}
	}
	if err := replaceFiles(request.Files); err != nil {
		return err
	}
	if err := mountProc(); err != nil {
		return err
	}
	if err := setUpNetwork(request.UserNamespace); err != nil {
		return err
	}
	if request.Hostname != "" {
		if err := unix.Sethostname([]byte(request.Hostname)); err != nil {
			return fmt.Errorf("cannot set the host name to %q: %w", request.Hostname, err)
		}
	}
	return performMounts(mounts, func() error {
		if request.RuntimeDir == "" {
			return nil
		}
		// Only the owner can use this directory, so that a pallium in the namespaces can also store its state there.
		if err := mount("tmpfs", string(request.RuntimeDir), "tmpfs", systemMountFlags, "mode=0700"); err != nil {
			return fmt.Errorf("cannot hide the state of the sessions: %w", err)
		}
		return nil
	})
}

// setUpNetwork makes the network namespace usable for programs that only need the loopback interface.
func setUpNetwork(userNamespace bool) error {
	loopback, err := netlink.LinkByName("lo")
	if err == nil {
		err = netlink.LinkSetUp(loopback)
	}
	if err != nil {
		return fmt.Errorf("cannot activate the loopback interface: %w", err)
	}
	// This allows programs like ping to send ICMP echo requests without privileges. The range contains the groups of all
	// users that exist in the namespaces.
	groups := "0 2147483647"
	if userNamespace {
		groups = "0 0"
	}
	if err := sysutil.WriteSysctl("net/ipv4/ping_group_range", groups); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func replaceFiles(files map[string][]byte) error {
	if err := validateFiles(files); err != nil {
		return err
	}
	for _, path := range slices.Sorted(maps.Keys(files)) {
		if err := replaceFile(path, files[path]); err != nil {
			return err
		}
	}
	return nil
}

// readFile reads a file that belongs to other programs. Whatever they have put there, this does not take long.
func readFile(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFile {
		return nil, fmt.Errorf("%s is not a regular file of at most %d bytes", path, maxFile)
	}
	return io.ReadAll(io.LimitReader(file, maxFile))
}

// endAll ends all processes in the PID namespace: first with SIGTERM, and after a grace period with SIGKILL. After that,
// the init process has to end. If there are still other processes, the kernel ends them together with it.
func (s *server) endAll() {
	if os.Getpid() != 1 {
		panic("only an init process can end all others")
	}
	s.mu.Lock()
	s.ending = true
	s.mu.Unlock()
	for _, step := range []struct {
		signal unix.Signal
		wait   time.Duration
	}{{unix.SIGTERM, programGrace}, {unix.SIGKILL, killTime}} {
		unix.Kill(-1, step.signal)
		unix.Kill(-1, unix.SIGCONT) // A stopped process would not notice SIGTERM.
		for deadline := time.Now().Add(step.wait); time.Now().Before(deadline); time.Sleep(endInterval) {
			if !s.collect() {
				s.reports.Wait()
				return
			}
		}
	}
}
