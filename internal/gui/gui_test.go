package gui

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

func TestEnvironment(t *testing.T) {
	desktop := []string{
		"DISPLAY=:1", "XAUTHORITY=/run/user/1000/cookie", "XDG_SESSION_TYPE=wayland", "WAYLAND_DISPLAY=wayland-0", "SESSION_MANAGER=local/x",
		"GDK_BACKEND=wayland,x11", "QT_QPA_PLATFORM=xcb", "SDL_VIDEODRIVER=Wayland", "MOZ_ENABLE_WAYLAND=1", "OTHER=wayland",
	}
	original := slices.Clone(desktop)
	for name, test := range map[string]struct {
		access Access
		want   []string
	}{
		"unchanged": {Access{}, desktop},
		"without cookie": {
			Access{Display: ":0"}, append(slices.Clone(desktop[1:]), "DISPLAY=:0"),
		},
		"direct access": {
			Access{Display: ":0.1", Authority: "/cookie"}, append(slices.Clone(desktop[2:]), "DISPLAY=:0.1", "XAUTHORITY=/cookie"),
		},
		"nested": {
			Access{Display: ":0", Authority: "/cookie", OnlyX11: true},
			[]string{"QT_QPA_PLATFORM=xcb", "OTHER=wayland", "DISPLAY=:0", "XAUTHORITY=/cookie", "XDG_SESSION_TYPE=x11"},
		},
	} {
		if got := test.access.Environment(desktop); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
	if !slices.Equal(desktop, original) {
		t.Errorf("the original environment has changed: %q", desktop)
	}
	if got := (Access{Display: ":0"}).Environment(nil); !slices.Equal(got, []string{"DISPLAY=:0"}) {
		t.Errorf("got %q from an empty environment", got)
	}
}

// setEnvironment replaces all environment variables for the duration of a test.
func setEnvironment(t *testing.T, env ...string) {
	t.Helper()
	for _, entry := range append(os.Environ(), env...) {
		name, value, _ := strings.Cut(entry, "=")
		t.Setenv(name, value) // restores the variable at the end
		if !slices.Contains(env, entry) {
			os.Unsetenv(name)
		}
	}
}

// disableUmask makes sure that a test notices if new files have too many permissions.
func disableUmask(t *testing.T) {
	mask := unix.Umask(0)
	t.Cleanup(func() { unix.Umask(mask) })
}

// startDisplay calls [Start] in an environment with only the given variables. The cleanup runs at the end of the test.
func startDisplay(t *testing.T, settings Settings, env ...string) (*Display, error) {
	t.Helper()
	disableUmask(t)
	settings.Directory, settings.Owner = t.TempDir(), sandbox.Account{UID: os.Getuid(), GID: os.Getgid()}
	setEnvironment(t, append(env, "TMPDIR="+os.TempDir())...) // Tests need it for their files.
	cleanup := new(sysutil.Cleanup)
	t.Cleanup(func() {
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
	})
	return Start(t.Context(), settings, cleanup)
}

func TestStartErrors(t *testing.T) {
	directory := t.TempDir()
	socket, home := filepath.Join(directory, "X0"), "HOME="+directory
	(&xServer{cookie: "secret"}).listen(t, socket)
	own := map[string]string{Program: "/bin/true"}
	unreadable := filepath.Join(directory, "unreadable")
	if err := os.WriteFile(unreadable, make([]byte, maxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	const prefix = "cannot provide an X server for graphical programs: "
	for name, test := range map[string]struct {
		mode config.GUI
		env  []string
		want string
	}{
		"no display":        {config.GUIXpra, []string{home}, "the environment variable DISPLAY is not set, so there is no display on which windows could appear"},
		"empty display":     {config.GUIExpose, []string{home, "DISPLAY="}, "the environment variable DISPLAY is not set, so there is no display on which windows could appear"},
		"invalid display":   {config.GUIExpose, []string{home, "DISPLAY=0"}, `the environment variable DISPLAY contains "0", which is not the address of an X server`},
		"missing server":    {config.GUIXpra, []string{home, "DISPLAY=" + directory + "/X1"}, "cannot use the X display " + directory + "/X1: cannot connect to " + directory + "/X1: connect: no such file or directory"},
		"no cookie":         {config.GUIXpra, []string{home, "DISPLAY=" + socket}, "cannot use the X display " + socket + ": it refuses the connection: Authorization  [31mrequired"},
		"unreadable cookie": {config.GUIExpose, []string{home, "DISPLAY=" + socket, "XAUTHORITY=" + unreadable}, "cannot use the X display " + socket + ": cannot read the file with its cookie: " + unreadable + " has more than 1048576 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := startDisplay(t, Settings{Mode: test.mode, Tools: own}, test.env...)
			if err == nil || err.Error() != prefix+test.want {
				t.Errorf("got the error %v, want %q", err, prefix+test.want)
			}
		})
	}
	t.Run("missing Xpra", func(t *testing.T) {
		_, err := startDisplay(t, Settings{Mode: config.GUIXpra, Tools: map[string]string{Program: "missing-xpra"}}, home, "DISPLAY="+socket)
		if want := `cannot find missing-xpra, which the global configuration sets as the path of the program "xpra"`; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got the error %v, want %q", err, want)
		}
	})
}

func TestExpose(t *testing.T) {
	directory := t.TempDir()
	socket := filepath.Join(directory, "X0")
	(&xServer{cookie: "secret"}).listen(t, socket)
	if err := os.WriteFile(filepath.Join(directory, ".Xauthority"), universalAuthority([]byte("secret")), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := startDisplay(t, Settings{Mode: config.GUIExpose, Programs: sandbox.Account{OwnFiles: true}}, "HOME="+directory, "DISPLAY="+socket)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Access{Display: ":0", Authority: "/tmp/.X11-unix/.Xauthority"}); d.Access != want {
		t.Errorf("got %+v, want %+v", d.Access, want)
	}
	mounts := d.Mounts()
	authority := filepath.Join(d.Directory, "gui/authority")
	var got [][2]string
	for _, m := range mounts {
		got = append(got, [2]string{m.Source, m.Target})
	}
	want := [][2]string{{"pallium", "/tmp/.X11-unix"}, {socket, "/tmp/.X11-unix/X0"}, {authority, "/tmp/.X11-unix/.Xauthority"}}
	if !reflect.DeepEqual(got, want) || mounts[0].Type != "tmpfs" || !mounts[1].Original || !mounts[2].Original {
		t.Errorf("got the mounts %+v, want %v", mounts, want)
	}
	if entries, err := readAuthority(authority); err != nil || string(findCookie(entries, place{hostname: "another"})) != "secret" {
		t.Errorf("the programs do not find the cookie: %+v (%v)", entries, err)
	}
	if info, err := os.Stat(authority); err != nil || info.Mode() != 0o600 {
		t.Errorf("got the mode %v (%v) for the file with the cookie", info.Mode(), err)
	}
	if err := errors.Join(d.AwaitServer(t.Context()), d.AwaitWindows(t.Context())); err != nil {
		t.Error(err)
	}

	t.Run("without cookie", func(t *testing.T) { // The server identifies the user.
		socket := filepath.Join(t.TempDir(), "X0")
		new(xServer).listen(t, socket)
		d, err := startDisplay(t, Settings{Mode: config.GUIExpose, Programs: sandbox.Account{OwnFiles: true}}, "DISPLAY="+socket)
		if err != nil {
			t.Fatal(err)
		}
		if mounts := d.Mounts(); len(mounts) != 2 || d.Access.Authority != "" {
			t.Errorf("got the mounts %+v and the access %+v", mounts, d.Access)
		}
	})
	t.Run("connection", func(t *testing.T) {
		// An X server without other clients would reset itself if the connection ended before the session.
		socket := filepath.Join(t.TempDir(), "X0")
		ended := new(xServer).listen(t, socket)
		setEnvironment(t, "DISPLAY="+socket)
		cleanup := new(sysutil.Cleanup)
		if _, err := Start(t.Context(), Settings{Mode: config.GUIExpose, Directory: t.TempDir(), Programs: sandbox.Account{OwnFiles: true}}, cleanup); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-ended:
			t.Errorf("the connection has already ended: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if err := cleanup.Run(); err != nil {
			t.Error(err)
		}
		if err := <-ended; err != io.EOF {
			t.Errorf("got the error %v", err)
		}
	})
	t.Run("reset", func(t *testing.T) { // The last client of the server has just gone.
		socket := filepath.Join(t.TempDir(), "X0")
		(&xServer{resets: 1}).listen(t, socket)
		if _, err := startDisplay(t, Settings{Mode: config.GUIExpose, Programs: sandbox.Account{OwnFiles: true}}, "DISPLAY="+socket); err != nil {
			t.Error(err)
		}
	})
	t.Run("only in the network of the host", func(t *testing.T) {
		server := display{number: 1<<30 + os.Getpid()}
		new(xServer).listen(t, "@"+server.socket())
		_, err := startDisplay(t, Settings{Mode: config.GUIExpose}, "DISPLAY="+server.String())
		if err == nil || !strings.Contains(err.Error(), "only has a socket in the network of the host") || !strings.Contains(err.Error(), `Set the property "gui" to true`) {
			t.Errorf("got the error %v", err)
		}
	})
	t.Run("TCP", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			if conn, err := listener.Accept(); err == nil {
				new(xServer).serve(conn)
			}
		}()
		server := display{host: "127.0.0.1", number: listener.Addr().(*net.TCPAddr).Port - firstPort}
		_, err = startDisplay(t, Settings{Mode: config.GUIExpose}, "DISPLAY="+server.String())
		if err == nil || !strings.Contains(err.Error(), "cannot reach the X display "+server.String()) || !strings.Contains(err.Error(), `Set the property "gui" to true`) {
			t.Errorf("got the error %v", err)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		d, err := startDisplay(t, Settings{})
		if err != nil || d.Access != (Access{}) {
			t.Fatalf("got %+v (%v)", d, err)
		}
		if mounts := d.Mounts(); mounts != nil {
			t.Errorf("got the mounts %v", mounts)
		}
		if err := errors.Join(d.AwaitServer(t.Context()), d.AwaitWindows(t.Context())); err != nil {
			t.Error(err)
		}
		if entries, err := os.ReadDir(d.Directory); err != nil || len(entries) > 0 {
			t.Errorf("got the files %v (%v)", entries, err)
		}
	})
}

func TestKeepCookies(t *testing.T) {
	const session = "session"
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	local := func(address, number, cookie string) authorization {
		return authorization{familyLocal, address, number, cookieMethod, []byte(cookie)}
	}
	entries := []authorization{
		local(session, "0", "old"), local(hostname, "0", "first"), local("other", "0", "other computer"),
		{familyIPv4, "\xc0\x00\x02\x01", "0", cookieMethod, []byte("IPv4")}, local(hostname, "1", "second"),
	}
	want := append([]authorization{local(session, "0", "first"), local(session, "1", "second")}, entries...)
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	for name, entries := range map[string][]authorization{".Xauthority": entries, "other": {entries[2]}, "universal": {{family: familyAny, method: cookieMethod}}} {
		var content []byte
		for _, entry := range entries {
			content = append(content, entry.encode()...)
		}
		if err := os.WriteFile(path(name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path("unreadable"), make([]byte, maxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".Xauthority", path("link")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(directory)
	home, own := "HOME="+directory, sandbox.Account{}
	for name, test := range map[string]struct {
		hostname string
		programs sandbox.Account
		env      []string
		target   string // empty if nothing has to change
	}{
		"home directory":            {session, own, []string{home}, path(".Xauthority")},
		"variable":                  {session, own, []string{"HOME=/", "XAUTHORITY=" + path(".Xauthority")}, path(".Xauthority")},
		"link":                      {session, own, []string{"HOME=/", "XAUTHORITY=" + path("link")}, path(".Xauthority")},
		"relative path":             {session, own, []string{home, "XAUTHORITY=.Xauthority"}, ""},
		"no home directory":         {session, own, nil, ""},
		"name of the host":          {hostname, own, []string{home}, ""},
		"files of the sandbox":      {session, sandbox.Account{OwnFiles: true}, []string{home}, ""},
		"no access":                 {session, sandbox.Account{User: &netns.User{UID: 1}}, []string{home}, ""},
		"only other computers":      {session, own, []string{home, "XAUTHORITY=" + path("other")}, ""},
		"independent of the name":   {session, own, []string{home, "XAUTHORITY=" + path("universal")}, ""},
		"missing file":              {session, own, []string{home, "XAUTHORITY=" + path("missing")}, ""},
		"file that is not readable": {session, own, []string{home, "XAUTHORITY=" + path("unreadable")}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := startDisplay(t, Settings{Hostname: test.hostname, Programs: test.programs}, test.env...)
			if err != nil || d.Access != (Access{}) {
				t.Fatalf("got %+v (%v)", d, err)
			}
			mounts := d.Mounts()
			if test.target == "" {
				files, err := os.ReadDir(d.Directory)
				if err != nil || len(mounts)+len(files) > 0 {
					t.Errorf("got the mounts %+v and the files %v (%v)", mounts, files, err)
				}
				return
			}
			source := filepath.Join(d.Directory, "gui/authority")
			if want := []netns.Mount{{Source: source, Target: test.target, Original: true, SkipMissing: true, Exact: true}}; !reflect.DeepEqual(mounts, want) {
				t.Fatalf("got the mounts %+v, want %+v", mounts, want)
			}
			if got, err := readAuthority(source); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("got the entries %+v (%v), want %+v", got, err, want)
			}
			if info, err := os.Stat(source); err != nil || info.Mode() != 0o600 {
				t.Errorf("got the mode %v (%v)", info.Mode(), err)
			}
		})
	}
}

func TestHideWayland(t *testing.T) {
	runtime, other, links := t.TempDir(), t.TempDir(), t.TempDir()
	for _, path := range []string{runtime + "/wayland-0", runtime + "/wayland-1", runtime + "/bus", runtime + "/special", other + "/socket"} {
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
	}
	if err := os.WriteFile(runtime+"/wayland-0.lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"wayland-0": other + "/socket", "wayland-1": "wayland-0", "wayland-2": "missing"} { // as on WSL
		if err := os.Symlink(text, filepath.Join(links, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(runtime)
	usual := []string{runtime + "/wayland-0", runtime + "/wayland-1"}
	jane := sandbox.Account{User: &netns.User{UID: 1000, GID: 1000}, Name: "jane", Home: "/home/jane", RuntimeDir: runtime} // has called sudo
	for name, test := range map[string]struct {
		owner               sandbox.Account
		runtimeDir, display string
		want                []string
	}{
		"default":        {runtimeDir: runtime, want: usual},
		"usual name":     {runtimeDir: runtime, display: "wayland-1", want: usual},
		"another name":   {runtimeDir: runtime, display: "special", want: append(slices.Clone(usual), runtime+"/special")},
		"path":           {runtimeDir: runtime, display: other + "/socket", want: append(slices.Clone(usual), other+"/socket")},
		"missing path":   {runtimeDir: runtime, display: other + "/missing", want: usual},
		"no directory":   {display: "wayland-0"},
		"missing":        {runtimeDir: runtime + "/missing"},
		"only the path":  {display: other + "/socket", want: []string{other + "/socket"}},
		"only a file":    {display: runtime + "/wayland-0.lock"},
		"relative paths": {runtimeDir: ".", display: "special"},
		"links":          {runtimeDir: links, want: []string{other + "/socket"}},
		"sudo":           {owner: jane, want: usual},
		"sudo -E":        {owner: jane, runtimeDir: runtime, want: usual},
		"root":           {owner: jane, runtimeDir: links, display: "special", want: append(slices.Clone(usual), runtime+"/special", other+"/socket")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_RUNTIME_DIR", test.runtimeDir)
			t.Setenv("WAYLAND_DISPLAY", test.display)
			d := &Display{directory: t.TempDir(), Settings: Settings{Owner: test.owner}}
			if err := d.hideWayland(); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, m := range d.mounts {
				got = append(got, m.Target)
				if want := (netns.Mount{Source: d.directory + "/empty", Target: m.Target, Original: true, SkipMissing: true, Exact: true}); !reflect.DeepEqual(m, want) {
					t.Errorf("got the mount %+v, want %+v", m, want)
				}
				if content, err := os.ReadFile(m.Source); err != nil || len(content) > 0 {
					t.Errorf("got the content %q (%v)", content, err)
				}
			}
			slices.Sort(got)
			slices.Sort(test.want)
			if !slices.Equal(got, test.want) {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}
