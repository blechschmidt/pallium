package gui

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// authorityPath is where programs find the cookie for their X server. The directory is always that of the session, and every user
// has access to it.
const authorityPath = socketDirectory + "/.Xauthority"

// The files in the directory of a session.
const (
	directoryName = "gui"
	authorityName = "authority"
	emptyName     = "empty"
	pinnedName    = "x11"
)

// Settings describe a session whose programs can show windows.
type Settings struct {
	// Mode says which X server the programs use.
	Mode config.GUI
	// Root says whether the user has root privileges. The current process always sees itself as root.
	Root bool
	// Owner is the user on whose behalf pallium runs. The windows appear on the display of this user.
	Owner sandbox.Account
	// Programs is the account of the programs, and GVisor says whether they run on gVisor.
	Programs sandbox.Account
	GVisor   bool
	// Directory is the directory of the session. It is removed after the cleanup.
	Directory string
	// RuntimeDir is the directory with the state of all sessions, which is hidden from programs.
	RuntimeDir string
	// Hostname is the name of the computer in the session.
	Hostname string
	// Tools replaces external programs. It comes from the global configuration.
	Tools map[string]string
}

// Display is the X server that the programs of a session use.
type Display struct {
	Settings
	// Access is what the programs need to know. It is empty if the profile does not say anything about graphical programs.
	Access Access

	directory string
	nested    *nested // nil if the programs use the X server of the user
	mounts    []netns.Mount
}

// Start prepares the X server of a session. A nested one starts in the background, see [Display.AwaitServer] and
// [Display.AwaitWindows]. The cleanup has to run after the programs have ended.
func Start(ctx context.Context, settings Settings, cleanup *sysutil.Cleanup) (*Display, error) {
	d := &Display{Settings: settings, directory: filepath.Join(settings.Directory, directoryName)}
	if settings.Mode == config.GUIUnchanged {
		if err := d.keepCookies(); err != nil { // This is only important for graphical programs, and possibly there are none.
			slog.Debug("programs possibly have no access to an X server", "error", err)
		}
		return d, nil
	}
	return d, explain(d.start(ctx, cleanup))
}

// keepCookies makes the X servers of the user accept programs as usual if these see the files of the host. In the authority file, most
// cookies belong to the name of the computer, which is another one in a session. The programs find the same cookies for both names.
func (d *Display) keepCookies() error {
	path := authorityFile(d.Programs.Environment(os.Environ()))
	if d.Programs.OwnFiles || !filepath.IsAbs(path) {
		return nil // Either the programs have no access to the file, or it is not always the same one.
	}
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}
	var entries []authorization
	err = d.Programs.Act(func() (err error) { // Another user than the current one possibly has no access to the file.
		entries, err = readAuthority(path)
		return err
	})
	if err != nil {
		return err
	}
	copies := renameComputer(entries, hostname, d.Hostname)
	if len(copies) == 0 || hostname == d.Hostname {
		return nil
	}
	if err := makeDirectory(d.directory, 0o711); err != nil {
		return err
	}
	// Programs use the first entry that applies. An old one for the name of the session would belong to another computer.
	var content []byte
	for _, entry := range slices.Concat(copies, entries) {
		content = append(content, entry.encode()...)
	}
	authority := filepath.Join(d.directory, authorityName)
	if err := writeFile(authority, content, d.Programs.User); err != nil {
		return err
	}
	return d.cover(authority, path)
}

// cover makes a file of the session appear instead of other ones of the user, as far as these exist. The user can change them at any
// time. A new link must not lead root to another file, so the mounts do not follow any.
func (d *Display) cover(source string, paths ...string) error {
	source, err := filepath.EvalSymlinks(source)
	if err != nil {
		return err
	}
	var targets []string
	for _, path := range paths { // Several ones can lead to the same file.
		target, err := filepath.EvalSymlinks(path)
		if err == nil && !slices.Contains(targets, target) {
			targets = append(targets, target)
			d.mounts = append(d.mounts, netns.Mount{Source: source, Target: target, Original: true, SkipMissing: true, Exact: true})
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// explain says what does not work because of an error, which can be nil.
func explain(err error) error {
	if err != nil {
		err = fmt.Errorf("cannot provide an X server for graphical programs: %w", err)
	}
	return err
}

func (d *Display) start(ctx context.Context, cleanup *sysutil.Cleanup) error {
	if err := makeDirectory(d.directory, 0o711); err != nil {
		return err
	}
	if d.Mode == config.GUIExpose {
		return d.expose(ctx, cleanup)
	}
	return d.nest(ctx, cleanup)
}

// Mounts returns the mounts for the namespaces of the programs. They have to come after all others. Their sources exist as soon as
// the X server accepts connections.
func (d *Display) Mounts() []netns.Mount { return d.mounts }

// AwaitServer waits until the X server accepts connections.
func (d *Display) AwaitServer(ctx context.Context) error {
	if d.nested == nil {
		return nil
	}
	return explain(d.nested.available.wait(ctx))
}

// AwaitWindows waits until windows of the programs would appear on the display of the user.
func (d *Display) AwaitWindows(ctx context.Context) error {
	if d.nested == nil {
		return nil
	}
	return explain(d.nested.attached.wait(ctx))
}

// userDisplay returns the display of the user, on which the windows of the session appear, and the cookie for it. The cookie is
// nil if the X server identifies the user in another way. If there is no access to the display, this is an error.
//
// One connection remains open until the cleanup. An X server resets itself or ends as soon as its last client disconnects. If the
// session were the only client, this could interrupt the next connection, and would undo changes of the settings of the server.
func (d *Display) userDisplay(ctx context.Context, cleanup *sysutil.Cleanup) (display, []byte, error) {
	env := d.Owner.Environment(os.Environ())
	text := sysutil.Variable(env, "DISPLAY")
	if text == "" {
		return display{}, nil, errors.New("the environment variable DISPLAY is not set, so there is no display on which windows could appear")
	}
	server, err := parseDisplay(text)
	if err != nil {
		return display{}, nil, err
	}
	var cookie []byte
	connect := func() error {
		conn, err := dial(ctx, server)
		if err != nil {
			return err
		}
		if cookie, err = cookieFor(server, remoteAddress(conn), authorityFile(env)); err != nil {
			conn.Close()
			return fmt.Errorf("cannot read the file with its cookie: %w", err)
		}
		client, err := open(ctx, conn, cookie)
		if err != nil {
			return err
		}
		client.hold()
		cleanup.Add(client.close)
		return nil
	}
	err = d.Owner.Act(func() error { return duringReset(ctx, server, connect) }) // The last session has possibly just ended.
	if err != nil {
		return display{}, nil, fmt.Errorf("cannot use the X display %s: %w", server, err)
	}
	return server, cookie, nil
}

// authorityFile returns the path of the file in which programs with the given environment find their cookies.
func authorityFile(env []string) string {
	if path := sysutil.Variable(env, "XAUTHORITY"); path != "" {
		return path
	}
	return filepath.Join(sysutil.Variable(env, "HOME"), ".Xauthority")
}

// cookieFor returns the cookie for a server from an authority file. The address is that of a server on a network.
func cookieFor(server display, address netip.Addr, authority string) ([]byte, error) {
	entries, err := readAuthority(authority)
	if err != nil {
		return nil, err
	}
	hostname, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	where := place{hostname: hostname, number: server.number}
	if address.IsValid() {
		where.addresses = []netip.Addr{address}
	}
	return findCookie(entries, where), nil
}

// provide makes programs use the server with the given socket and cookie, and no other one of the host.
func (d *Display) provide(ctx context.Context, server display, socket string, cookie []byte, cleanup *sysutil.Cleanup) error {
	d.Access = Access{Display: server.String(), OnlyX11: d.nested != nil}
	d.mounts = []netns.Mount{
		{
			Source: "pallium", Target: socketDirectory, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC,
			Options: map[string]string{"mode": "1777"},
		},
		{Source: socket, Target: socketPath(server.number), Original: true},
	}
	if len(cookie) > 0 {
		authority := filepath.Join(d.directory, authorityName)
		if err := writeFile(authority, universalAuthority(cookie), d.Programs.User); err != nil {
			return err
		}
		d.Access.Authority = authorityPath
		d.mounts = append(d.mounts, netns.Mount{Source: authority, Target: authorityPath, Original: true})
	}
	if d.Programs.OwnFiles {
		return nil
	}
	if d.nested != nil {
		if err := d.hideWayland(); err != nil {
			return err
		}
	}
	// The programs see the files of the host, so the mounts need the directory there.
	if err := keepDirectory(ctx, socketDirectory, d.Root, cleanup); err != nil {
		slog.Debug("the directory for the sockets of X servers can disappear", "error", err)
	}
	return nil
}

// hideWayland covers the sockets of the Wayland compositors of the user. Many programs prefer them to the X server, so that their
// windows would not be isolated.
func (d *Display) hideWayland() error {
	sockets := waylandSockets(os.Environ())
	if d.Owner.User != nil { // The own environment is that of root, and not the one in which the compositor runs.
		sockets = append(sockets, waylandSockets(d.Owner.Environment(os.Environ()))...)
	}
	if len(sockets) == 0 {
		return nil
	}
	empty := filepath.Join(d.directory, emptyName)
	if err := writeFile(empty, nil, nil); err != nil {
		return err
	}
	return d.cover(empty, sockets...)
}

// waylandSockets returns the paths of the sockets that programs with the given environment can find. They can be links.
func waylandSockets(env []string) (sockets []string) {
	const prefix = "wayland-"
	directory, own := sysutil.Variable(env, "XDG_RUNTIME_DIR"), sysutil.Variable(env, "WAYLAND_DISPLAY")
	candidates := []string{own}
	entries, _ := os.ReadDir(directory) // If there is no such directory, there is no socket in it either.
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) || entry.Name() == own {
			candidates = append(candidates, filepath.Join(directory, entry.Name()))
		}
	}
	for _, path := range candidates {
		if info, err := os.Stat(path); filepath.IsAbs(path) && err == nil && info.Mode().Type() == fs.ModeSocket {
			sockets = append(sockets, path)
		}
	}
	return sockets
}

// Access is what the programs of a session need to know in order to use its X server. The zero value does not change anything.
type Access struct {
	// Display is the value of the environment variable DISPLAY.
	Display string `json:"display,omitempty"`
	// Authority is the path of the file with the cookie. If it is empty, the server identifies the user in another way.
	Authority string `json:"authority,omitempty"`
	// OnlyX11 says that programs must not use anything else than this server for their windows.
	OnlyX11 bool `json:"onlyX11,omitempty"`
}

var (
	// otherVariables lead to services of the desktop that are not available together with a nested X server.
	otherVariables = []string{"WAYLAND_DISPLAY", "WAYLAND_SOCKET", "SESSION_MANAGER"}
	// toolkitVariables can require that programs use Wayland.
	toolkitVariables = []string{
		"CLUTTER_BACKEND", "EGL_PLATFORM", "ELECTRON_OZONE_PLATFORM_HINT", "GDK_BACKEND", "MOZ_ENABLE_WAYLAND", "QT_QPA_PLATFORM",
		"SDL_VIDEODRIVER", "SDL_VIDEO_DRIVER",
	}
)

// Environment returns the environment for a program that uses the X server.
func (a Access) Environment(env []string) []string {
	if a.Display == "" {
		return env
	}
	set := []string{"DISPLAY=" + a.Display}
	if a.Authority != "" {
		set = append(set, "XAUTHORITY="+a.Authority)
	}
	if a.OnlyX11 {
		env = slices.DeleteFunc(slices.Clone(env), func(variable string) bool {
			name, value, _ := strings.Cut(variable, "=")
			return slices.Contains(otherVariables, name) || slices.Contains(toolkitVariables, name) &&
				(name == "MOZ_ENABLE_WAYLAND" || strings.Contains(strings.ToLower(value), "wayland"))
		})
		set = append(set, "XDG_SESSION_TYPE=x11")
	}
	return sysutil.SetVariables(env, set...)
}

// makeDirectory creates a directory with these permissions, whatever the umask is.
func makeDirectory(path string, mode fs.FileMode) error {
	if err := os.Mkdir(path, mode.Perm()); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// writeFile creates a file to which only the given user has access, or only the current one if there is none. No other user may have
// access to the directory.
func writeFile(path string, content []byte, owner *netns.User) error {
	return errors.Join(os.WriteFile(path, content, 0o600), own(path, owner))
}

func own(path string, user *netns.User) error {
	if user == nil {
		return nil
	}
	return os.Lchown(path, user.UID, user.GID)
}
