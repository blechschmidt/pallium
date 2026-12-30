package audio

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/relay"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// checkTimeout limits how long a daemon can take to answer. It possibly starts only when somebody connects. Tests use a shorter time.
var checkTimeout = 20 * time.Second

// directoryName is the name of the directory for the socket of the proxy in the directory of a session.
const directoryName = "audio"

// Settings describe a session whose programs can use sound.
type Settings struct {
	// Owner is the user whose daemon the programs use.
	Owner sandbox.Account
	// Programs is the account of the programs, and GVisor says whether they run on gVisor.
	Programs sandbox.Account
	GVisor   bool
	// Directory is the directory of the session. It is removed after the cleanup.
	Directory string
	// RuntimeDir is the directory with the state of all sessions, which is hidden from programs.
	RuntimeDir string
}

// Sound is what the programs of a session need in order to use the daemon.
type Sound struct {
	Access Access
	// Mounts are the mounts for the namespaces of the programs. They have to come after those of the sandbox.
	Mounts []netns.Mount
	// GuestSocket is the socket that the programs need if they run on gVisor. Otherwise, it is nil.
	GuestSocket *netns.GuestSocket
}

// Start makes the PulseAudio daemon of the user available to programs until the cleanup. If there is no daemon, this is an error.
func Start(ctx context.Context, settings Settings, cleanup *sysutil.Cleanup) (Sound, error) {
	sound, err := start(ctx, settings, cleanup)
	if err != nil {
		return Sound{}, fmt.Errorf("cannot provide sound: %w", err)
	}
	return sound, nil
}

func start(ctx context.Context, settings Settings, cleanup *sysutil.Cleanup) (Sound, error) {
	s, err := findServer(ctx, settings.Owner)
	if err != nil {
		return Sound{}, err
	}
	// The directory belongs to the current user. The programs only get access to the socket.
	directory := filepath.Join(settings.Directory, directoryName)
	if err := os.Mkdir(directory, 0o700); err != nil {
		return Sound{}, err
	}
	socket := filepath.Join(directory, socketName)
	listener, err := listen(socket, settings.Programs.User)
	if err != nil {
		return Sound{}, err
	}
	relay.Serve(listener, func(ctx context.Context) { s.serve(ctx, listener) }, cleanup)

	// Programs find the socket in a directory of their own. If they do not see the files of the host, this is the usual one.
	var sound Sound
	parent := settings.Programs.RuntimeDir
	if !settings.Programs.OwnFiles {
		parent = settings.RuntimeDir
		sound.Mounts = append(sound.Mounts, netns.Mount{ // Another user than root has no access to the directory otherwise.
			Source: "pallium", Target: parent, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC,
			Options: map[string]string{"mode": "0711"},
		})
	}
	parent = filepath.Join(parent, "pulse")
	sound.Mounts = append(sound.Mounts, settings.Programs.PrivateDirectory(parent))
	path := filepath.Join(parent, socketName)
	sound.Access.Server = "unix:" + path
	if settings.GVisor { // Clients of PulseAudio send their identity.
		sound.GuestSocket = &netns.GuestSocket{Path: path, Target: filepath.Join(parent, "host")}
		path = sound.GuestSocket.Target
	}
	sound.Mounts = append(sound.Mounts, netns.Mount{Source: socket, Target: path, Original: true})
	if settings.Programs.OwnFiles || !s.address.isLocal() {
		return sound, nil
	}
	mounts, err := netns.Cover(socket, s.address.address) // Some programs do not take the environment variable into account.
	sound.Mounts = append(sound.Mounts, mounts...)
	return sound, err
}

// listen creates the socket of the proxy, to which only the given user can connect.
func listen(path string, user *netns.User) (*net.UnixListener, error) {
	var listener *net.UnixListener
	err := sysutil.WithShortPath(path, func(short string) (err error) {
		listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: short, Net: "unix"})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("cannot create the socket %s: %w", path, err)
	}
	listener.SetUnlinkOnClose(false) // Its path is only valid now, and the directory is removed anyway.
	err = os.Chmod(path, 0o600)
	if user != nil {
		err = errors.Join(err, os.Lchown(path, user.UID, user.GID))
	}
	if err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

// Access is what the programs of a session need to know in order to use the daemon. The zero value does not change anything.
type Access struct {
	// Server is the address of the daemon in the format of the environment variable PULSE_SERVER.
	Server string `json:"server,omitempty"`
}

// otherVariables describe the daemon of the user, to which the programs do not have direct access.
var otherVariables = []string{"PULSE_COOKIE", "PULSE_RUNTIME_PATH"}

// Environment returns the environment for a program that uses the daemon.
func (a Access) Environment(env []string) []string {
	if a.Server == "" {
		return env
	}
	env = slices.DeleteFunc(slices.Clone(env), func(variable string) bool {
		name, _, _ := strings.Cut(variable, "=")
		return slices.Contains(otherVariables, name)
	})
	return sysutil.SetVariables(env, serverVariable+"="+a.Server)
}
