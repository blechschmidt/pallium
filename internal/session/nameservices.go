package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// nameServices contains the directories with the sockets of services that look up names for the programs of the host. The C
// library prefers them to the servers in resolv.conf, so their queries would bypass the session.
var nameServices = []string{
	"/run/systemd/resolve", // systemd-resolved
	"/run/nscd",
	"/run/avahi-daemon",
}

// nameServiceGuard hides the directories of name services from the programs in the session. It does not matter if the
// services create new sockets in them. But a directory can also appear later than the session. When a service starts again,
// systemd can even replace the directory. The kernel then removes what has covered the old one.
type nameServiceGuard struct {
	directories []string

	mu   sync.Mutex
	sets []namespaceMounter
}

// namespaceMounter is the part of [netns.Namespace] that the guard needs.
type namespaceMounter interface {
	Mount(ctx context.Context, mounts []netns.Mount) error
	Done() <-chan struct{}
}

// watchNameServices returns a guard for the given directories, which watches them until the cleanup.
func watchNameServices(directories []string, cleanup *sysutil.Cleanup) *nameServiceGuard {
	g := &nameServiceGuard{directories: directories}
	events, err := watchEntries(directories)
	if err != nil {
		slog.Warn("If a name service of the system starts during the session, programs may use it. Their queries would not go "+
			"through the session.", "error", err)
		return g
	}
	cleanup.Add(events.Close)
	go func() {
		buffer := make([]byte, 16<<10)
		for {
			size, err := events.Read(buffer)
			if err != nil {
				return // The session ends.
			}
			g.update(buffer[:size])
		}
	}()
	return g
}

// watchEntries returns a file from which the kernel reports new entries with the paths, whether they exist or not.
func watchEntries(paths []string) (*os.File, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, os.NewSyscallError("inotify_init1", err)
	}
	events := os.NewFile(uintptr(fd), "inotify")
	for _, path := range paths {
		// A system without the directory does not have the service.
		_, err := unix.InotifyAddWatch(fd, filepath.Dir(path), unix.IN_CREATE|unix.IN_MOVED_TO|unix.IN_ONLYDIR)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			events.Close()
			return nil, &os.PathError{Op: "inotify_add_watch", Path: filepath.Dir(path), Err: err}
		}
	}
	return events, nil
}

// hideFrom hides the services from the programs in a set of namespaces. Call it before the first of them starts.
func (g *nameServiceGuard) hideFrom(ctx context.Context, set namespaceMounter) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sets = append(g.sets, set)
	return set.Mount(ctx, covers(g.directories))
}

// update covers the directories about which the kernel has sent events.
func (g *nameServiceGuard) update(events []byte) {
	names, complete := newEntries(events)
	mounts := covers(slices.DeleteFunc(slices.Clone(g.directories), func(directory string) bool {
		return complete && !slices.Contains(names, filepath.Base(directory))
	}))
	if len(mounts) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, set := range g.sets {
		if err := set.Mount(context.Background(), mounts); err != nil {
			select {
			case <-set.Done():
			default:
				slog.Warn("Programs may use a name service of the system, whose queries do not go through the session.", "error", err)
			}
		}
	}
}

// covers returns mounts that hide the content of the given directories.
func covers(directories []string) []netns.Mount {
	mounts := make([]netns.Mount, len(directories))
	for i, directory := range directories {
		mounts[i] = netns.Mount{
			Target: directory, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC | unix.MS_RDONLY,
			Options: map[string]string{"mode": "0755"}, SkipMissing: true,
		}
	}
	return mounts
}

// newEntries returns the names in a message of inotify. It is not complete if there have been too many events.
func newEntries(message []byte) (names []string, complete bool) {
	complete = true
	for len(message) >= unix.SizeofInotifyEvent {
		var event unix.InotifyEvent
		if _, err := binary.Decode(message, binary.NativeEndian, &event); err != nil {
			return names, false
		}
		name := message[unix.SizeofInotifyEvent:]
		name = name[:min(len(name), int(event.Len))]
		message = message[unix.SizeofInotifyEvent+len(name):]
		if event.Mask&unix.IN_Q_OVERFLOW != 0 {
			complete = false
		}
		names = append(names, string(bytes.TrimRight(name, "\x00")))
	}
	return names, complete
}
