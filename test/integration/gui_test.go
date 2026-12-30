package integration

import (
	"encoding/hex"
	"fmt"
	"image/color"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The following tests check that the user sees the windows of the programs in a sandbox, and that these programs do not see
// anything else.

const (
	// hostWindow is the title of a window that does not belong to any session.
	hostWindow = "of the host"
	// xpraConfiguration is the configuration file of the user for Xpra. Without the first option, Xpra would look for OpenGL first,
	// which takes a long time. The others are for other servers. They would disturb a session, so pallium has to replace them.
	xpraConfiguration = `
opengl = no
bind-tcp = 192.0.2.1:10000
idle-timeout = 5
server-idle-timeout = 5
start-child = xclock -title ` + unwantedWindow + `
windows = no
`
	unwantedWindow = "unwanted"
	// xorgSockets is the directory in which programs look for X servers.
	xorgSockets = "/tmp/.X11-unix"

	// connectScript tries to reach the X server of the user at all addresses where programs look for it. The argument is its number.
	connectScript = `
import socket, sys
for prefix in "", "\0":
    try:
        socket.socket(socket.AF_UNIX).connect(prefix + "` + xorgSockets + `/X" + sys.argv[1])
        print("connected")
    except OSError as error:
        print(error.strerror)
`
	// typeScript presses keys as if the user had done it. Its arguments are the ID of the window, and a text that only consists of
	// lowercase letters and control characters, such as "\r" for the key Return.
	typeScript = `
import ctypes, sys, time
x11, test = ctypes.CDLL("libX11.so.6"), ctypes.CDLL("libXtst.so.6")
x11.XOpenDisplay.restype = ctypes.c_void_p
display = ctypes.c_void_p(x11.XOpenDisplay(None))
x11.XSetInputFocus(display, ctypes.c_ulong(int(sys.argv[1], 0)), 1, ctypes.c_ulong(0))
x11.XSync(display, 0)
time.sleep(1)
for character in sys.argv[2]:
    code = ord(character)
    key = x11.XKeysymToKeycode(display, ctypes.c_ulong(code if code >= 32 else 0xff00 | code)) & 0xff
    for is_pressed in 1, 0:
        test.XTestFakeKeyEvent(display, key, is_pressed, ctypes.c_ulong(0))
    x11.XSync(display, 0)
`
	// propertiesScript shows a window with the title "properties", with an icon that has one color. Its program calls an area opaque that
	// begins outside of the window.
	propertiesScript = `
import ctypes, time
x11 = ctypes.CDLL("libX11.so.6")
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XDefaultRootWindow.restype = x11.XCreateSimpleWindow.restype = x11.XInternAtom.restype = ctypes.c_ulong
display, number = ctypes.c_void_p(x11.XOpenDisplay(None)), ctypes.c_ulong
window = number(x11.XCreateSimpleWindow(display, number(x11.XDefaultRootWindow(display)), 0, 0, 50, 50, 0, number(0), number(0)))
def set_property(name, *values):
    atom, cardinal, array = number(x11.XInternAtom(display, name, 0)), number(6), (ctypes.c_long * len(values))(*values)
    x11.XChangeProperty(display, window, atom, cardinal, 32, 0, array, len(values))
set_property(b"_NET_WM_OPAQUE_REGION", -1, -1, 50, 50)
set_property(b"_NET_WM_ICON", 16, 16, *[0xffc03020] * 16 * 16)
x11.XStoreName(display, window, b"properties")
x11.XMapWindow(display, window)
x11.XSync(display, 0)
time.sleep(1000)
`
	// browserScript opens a page of a web server that runs in the same session.
	browserScript = `
		python3 -c '
import http.server
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()
http.server.HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()' &
		firefox http://127.0.0.1:8000/page`
)

// TestGUI covers the property "gui".
func TestGUI(t *testing.T) {
	d := newDesktop(t)
	d.startDisplay(t)
	d.configureXpra(t, xpraConfiguration)
	// Without other clients, the server resets itself after each session, which does not affect the next one. A program that the server
	// starts for this does not belong to a session.
	check := d.newSessionCheck(t)
	for range 2 {
		d.runWindow(t, `{"gui": "expose"}`, currentUser(t))
	}
	check.nothingRemainsSoon()
	// While the server resets itself, it closes the connections of programs.
	host := startProcess(t, d.command("sh", "-c", `until xclock -title "$0" -geometry +900+500; do sleep 0.1; done`, hostWindow), nil)
	d.awaitWindow(host, hostWindow)

	check = d.newSessionCheck(t)
	addProfile(t, "gui", `{
		"sandbox": {"gui": "xpra", "virtuser": "$tmp"},
		"run": {"command": "xclock -title clock -background '#c03020' & echo ready; wait"}
	}`)
	f := d.startSession(t, "gui")

	t.Run("xpra", func(t *testing.T) {
		// The window appears together with its content. Its title says that it belongs to a sandbox.
		d.awaitWindow(f, "clock (pallium)")
		d.awaitColor(f, color.NRGBA{R: 0xc0, G: 0x30, B: 0x20}, 10000)

		// The user can type into a window, which is above the other one.
		terminal := startPallium(t, "exec", "gui", "xterm", "-title", "terminal", "-e", "sh", "-c",
			`while read line; do if [ "$line" = typed ]; then echo "$line" > /tmp/typed; exit; fi; done`)
		terminal.patience = desktopTime
		d.enterUntilEnd(terminal, d.awaitWindow(terminal, "terminal (pallium)"), "typed\r")
		expectText(t, execIn(t, "gui", "cat /tmp/typed"), "typed\n")
	})

	t.Run("properties", func(t *testing.T) {
		f := startPallium(t, "exec", "gui", "python3", "-c", propertiesScript)
		f.patience = desktopTime
		// Without a setting, the opaque area prevents some versions of Xpra from showing windows of Firefox.
		window := d.awaitWindow(f, "properties (pallium)")
		// Some versions fail with the icon of each window if they add their logo to it.
		f.whileRunning(func() error {
			icon := d.run(t, "xprop", "-id", window, "-len", "100", "-notype", "32x", "_NET_WM_ICON") // only the beginning
			if want := "_NET_WM_ICON = 0x10, 0x10, 0xffc03020, "; !strings.HasPrefix(icon, want) {
				return fmt.Errorf("got the icon %q, want %q", icon, want)
			}
			return nil
		})
		f.end()
	})

	t.Run("host_socket", func(t *testing.T) { d.testHostSocket(t, "gui", d.display) })

	t.Run("browser", func(t *testing.T) { // the test test_gui of the Python version
		browser := startPallium(t, "exec", "gui", "sh", "-c", browserScript)
		browser.patience = desktopTime
		browser.waitForText(`"GET /page HTTP/1.1" 204`)
		d.awaitWindow(browser, "Mozilla Firefox (pallium)")
		browser.end()
	})
	f.end()
	check.nothingRemains()

	t.Run("default", func(t *testing.T) {
		// Without the property, programs that see the files of the host use the display as usual, although the cookie only applies to
		// the name of the host.
		d.showWindow(t, "{}", currentUser(t))
		d.showWindow(t, `{"gvisor": true}`, currentUser(t))
		if privileged() { // The programs run as the user to whom the display belongs.
			d.showWindow(t, fmt.Sprintf(`{"user": %q}`, d.account.Username), d.account.Username)
		}
	})

	t.Run("home", func(t *testing.T) {
		// Usually, the cookies are in the home directory of the user who runs the programs, and no variable says so.
		settings, home, name := "{}", os.Getenv("HOME"), currentUser(t)
		if privileged() {
			settings, home, name = fmt.Sprintf(`{"user": %q}`, d.account.Username), d.account.HomeDir, d.account.Username
		}
		path := filepath.Join(home, ".Xauthority")
		d.run(t, "cp", "--no-clobber", os.Getenv("XAUTHORITY"), path)
		t.Cleanup(func() { d.run(t, "rm", path) })
		t.Setenv("XAUTHORITY", "") // This restores the variable at the end.
		os.Unsetenv("XAUTHORITY")
		d.showWindow(t, settings, name)
	})

	t.Run("expose", func(t *testing.T) {
		check := d.newSessionCheck(t)
		screen := d.display + ".1" // not the default one
		t.Setenv("DISPLAY", screen)
		addProfile(t, "exposed", `{"sandbox": {"gui": "expose"}, "run": {"command": "xclock -title exposed & echo ready; wait"}}`)
		f := d.startSession(t, "exposed")
		d.awaitWindow(f, "exposed")
		// The programs see everything on this display.
		execIn(t, "exposed", fmt.Sprintf("xwininfo -display %s -name '%s' | grep Width", d.display, hostWindow))
		expectText(t, execIn(t, "exposed", "echo $DISPLAY; ls -A "+xorgSockets), screen+"\n.Xauthority\n"+filepath.Base(d.socket())+"\n")
		f.end()
		check.nothingRemains()
	})

	t.Run("other_user", func(t *testing.T) {
		if !privileged() {
			d.showWindow(t, `{"gui": "expose", "virtuser": {"name": "$tmp", "skeleton": false}}`, "tmp")
			return
		}
		d.showWindow(t, `{"gui": "expose", "user": "nobody"}`, "nobody")
		d.showWindow(t, `{"gui": true, "user": "nobody"}`, "nobody")
		t.Run("root", func(t *testing.T) {
			// Root has a session of the desktop, too. Xpra must not run its server as root then.
			for _, name := range []string{"SUDO_UID", "SUDO_GID"} {
				t.Setenv(name, "0")
			}
			d.showWindow(t, `{"gui": true}`, "root")
		})
	})

	t.Run("gvisor", func(t *testing.T) {
		user, name := `"virtuser": "$tmp"`, "tmp"
		if privileged() {
			user, name = `"user": "nobody"`, "nobody"
		}
		d.showWindow(t, `{"gui": "expose", "gvisor": true, `+user+`}`, name)
		// Xpra does not have to belong to the system. The programs do not see it.
		directory := sharedDir(t)
		if err := os.Mkdir(directory+"/bin", 0o755); err != nil {
			t.Fatal(err)
		}
		writeProgram(t, directory+"/program", `exec /usr/bin/xpra "$@"`)
		writeProgram(t, directory+"/bin/xpra", `exec "`+directory+`/program" "$@"`)
		t.Setenv("PATH", directory+"/bin:"+os.Getenv("PATH"))
		d.showWindow(t, `{"gui": true, "gvisor": true, `+user+`}`, name)
	})

	t.Run("access_list", func(t *testing.T) {
		// The X server accepts certain users without a cookie.
		original := d.run(t, "xhost")
		d.run(t, "xhost", "+si:localuser:"+d.account.Username)
		list := d.run(t, "xhost")
		if list == original {
			t.Fatalf("the list has not changed: %s", list)
		}
		defer d.run(t, "xhost", "-si:localuser:"+d.account.Username)
		t.Setenv("XAUTHORITY", filepath.Join(d.directory, "missing"))
		if !privileged() {
			d.showWindow(t, `{"gui": "expose"}`, currentUser(t))
			return
		}
		addProfile(t, "listed", `{"sandbox": {"gui": "expose", "user": "nobody"}, "run": {"command": "xclock -title listed & echo ready; wait"}}`)
		f := d.startSession(t, "listed")
		d.awaitWindow(f, "listed")
		other := d.startSession(t, "--new-session", "listed")
		nobody, err := user.Lookup("nobody")
		if err != nil {
			t.Fatal(err)
		}
		if during := d.run(t, "xhost"); !strings.Contains(during, "SI:localuser:#"+nobody.Uid+"\n") || !strings.HasPrefix(during, "access control enabled") {
			t.Errorf("got the list %s", during)
		}
		f.end()
		// The other session needs the same entry.
		if got := pallium(t, "exec", "-s", "1", "listed", "xset", "q"); got.status != 0 {
			t.Errorf("the programs of the other session have no access any more: %+v", got)
		}
		other.end()
		expectText(t, d.run(t, "xhost"), list)
	})

	t.Run("no_server", func(t *testing.T) { d.testRemoteDisplay(t) })
	t.Run("errors", func(t *testing.T) { d.testErrors(t) })
	t.Run("unexpected_end", func(t *testing.T) { d.testUnexpectedEnd(t) })
}

// configureXpra creates the configuration file of the user.
func (d *desktop) configureXpra(t *testing.T, content string) {
	t.Helper()
	d.run(t, "sh", "-ec", `mkdir -p "$HOME/.config/xpra"; echo "$0" > "$HOME/.config/xpra/xpra.conf"`, content)
	t.Cleanup(func() { d.run(t, "sh", "-c", `rm -r "$HOME/.config/xpra"`) })
}

// showWindow calls runWindow and checks that nothing remains of the session.
func (d *desktop) showWindow(t *testing.T, sandbox, user string) {
	t.Helper()
	check := d.newSessionCheck(t)
	d.runWindow(t, sandbox, user)
	check.nothingRemains()
}

// runWindow runs a program with a window in a new session, and checks that the given user runs it and that the window appears.
func (d *desktop) runWindow(t *testing.T, sandbox, user string) {
	t.Helper()
	start := time.Now()
	f := startPallium(t, "exec", fmt.Sprintf(`{"sandbox": %s}`, sandbox), "sh", "-c", "whoami; exec xclock -title window 2> /dev/null")
	f.patience = desktopTime
	title, isNested := "window", strings.Contains(sandbox, `"gui": true`)
	if isNested {
		title += " (pallium)"
	}
	d.awaitWindow(f, title)
	t.Logf("%s: the window has appeared after %v", sandbox, time.Since(start).Round(time.Millisecond))
	if isNested {
		d.checkXpra(t)
	}
	f.end()
	expectText(t, f.text(), user+"\n")
}

// checkXpra checks both parts of Xpra in the only session. The client has the identity of the user to whom the display belongs. The
// server has it as well, but never runs as root. If it is the same user, the two parts share the memory with the content of the windows.
func (d *desktop) checkXpra(t *testing.T) {
	t.Helper()
	owner := strconv.Itoa(os.Getuid())
	if privileged() {
		owner = os.Getenv("SUDO_UID")
	}
	for part, isOwner := range map[string]bool{"attach": true, "start": owner != "0"} {
		process := "/proc/" + strings.TrimSpace(d.run(t, "pgrep", "--oldest", "--full", "xpra "+part))
		status, err := os.ReadFile(process + "/status")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(status), "\nUid:\t"+owner+"\t"+owner+"\t"); got != isOwner {
			t.Errorf("xpra %s runs as the owner %s of the display: %v, want %v", part, owner, got, isOwner)
		}
		memory, err := os.ReadFile(process + "/maps")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := strings.Contains(string(memory), "/pixels"), owner != "0"; got != want {
			t.Errorf("xpra %s shares memory with the other part: %v, want %v", part, got, want)
		}
	}
}

// testHostSocket checks that the programs in a session with a nested X server have no access to the display of the user. The
// display is the one that they use instead.
func (d *desktop) testHostSocket(t *testing.T, profile, display string) {
	t.Helper()
	expectText(t, execIn(t, profile, "echo $DISPLAY; ls -A "+xorgSockets), display+"\n.Xauthority\nX"+display[1:]+"\n")
	// This is the socket of another server, which has other windows and another cookie.
	windows := execIn(t, profile, "xwininfo -root -tree")
	if !strings.Contains(windows, `"clock"`) || strings.Contains(windows, hostWindow) || strings.Contains(windows, unwantedWindow) {
		t.Errorf("the programs see these windows:\n%s", windows)
	}
	for _, line := range []string{"cat $XAUTHORITY", "env"} {
		if strings.Contains(execIn(t, profile, line), string(d.cookie)) {
			t.Errorf("%s: the programs get the cookie of the user", line)
		}
	}
	got := pallium(t, "exec", profile, "sh", "-c", "XAUTHORITY=/dev/null xdpyinfo")
	if got.status == 0 || !strings.Contains(got.stderr, "Authorization required") {
		t.Errorf("the nested server does not require a cookie: %+v", got)
	}
	// The server of the user also has a socket without a file, which belongs to the network of the host.
	want := "connected\n"
	if display != d.display {
		want = "No such file or directory\n"
	}
	expectText(t, d.run(t, "python3", "-c", connectScript, d.display[1:]), "connected\nconnected\n")
	pallium(t, "exec", profile, "python3", "-c", connectScript, d.display[1:]).expect(t, 0, want+"Connection refused\n", "")
}

// enterUntilEnd types a text into the window of a program until this ends. A window that has just appeared does not necessarily get
// the first keys.
func (d *desktop) enterUntilEnd(f *frontEnd, window, text string) {
	f.t.Helper()
	for deadline := time.Now().Add(f.patience); time.Now().Before(deadline); {
		_, err := d.output("python3", "-c", typeScript, window, text)
		select {
		case <-f.ended:
			if status := f.wait(); status != 0 {
				f.t.Errorf("the program with the window has ended with the status %d", status)
			}
			return
		case <-time.After(2 * time.Second):
			if err != nil {
				f.t.Log(err)
			}
		}
	}
	f.t.Fatal("the program does not get what the user types")
}

// testErrors checks what the user gets to know if something is missing. In all cases, the program does not start.
func (d *desktop) testErrors(t *testing.T) {
	check := d.newSessionCheck(t)
	expect := func(t *testing.T, mode, want string, env ...string) {
		t.Helper()
		cmd := palliumCommand("exec", fmt.Sprintf(`{"sandbox": {"gui": %s}}`, mode), "echo", "started")
		cmd.Env = append(os.Environ(), env...)
		runCommand(t, cmd, "").expect(t, 1, "", "Error: cannot provide an X server for graphical programs: "+want+"\n")
	}
	const nested, exposed, advice = "true", `"expose"`, `. Set the property "gui" to true instead, so that they use an X server of their own`
	for _, mode := range []string{nested, exposed} {
		expect(t, mode, "the environment variable DISPLAY is not set, so there is no display on which windows could appear", "DISPLAY=")
		expect(t, mode, `the environment variable DISPLAY contains "x", which is not the address of an X server`, "DISPLAY=x")
		expect(t, mode, "cannot use the X display :9999: cannot connect to "+xorgSockets+"/X9999: connect: no such file or directory", "DISPLAY=:9999")
		expect(t, mode, "cannot use the X display "+d.display+": it refuses the connection: Authorization required, but no authorization protocol specified",
			"XAUTHORITY="+filepath.Join(d.directory, "missing"))
	}

	address := d.forwardDisplay(t)
	expect(t, exposed, "the programs cannot reach the X display "+address+" from the network of the session"+advice, "DISPLAY="+address)

	t.Run("xpra", func(t *testing.T) {
		expect(t, nested, `the program "xpra" is needed, but it is not installed: executable file not found in $PATH`, "PATH=/nonexistent")
		for script, want := range map[string]string{
			"echo 'the reason' >&2; exit 5": "The server of Xpra has ended: exit status 5\nthe reason",
			"exit 0":                        "The server of Xpra has ended without an error",
		} {
			directory := sharedDir(t)
			writeProgram(t, directory+"/xpra", script)
			expect(t, nested, want, "PATH="+directory+":"+os.Getenv("PATH"))
		}
		// The X server would have access to everything in the home directory.
		home := strings.TrimSpace(d.run(t, "sh", "-ec", `mkdir "$HOME/bin"; cp /bin/true "$HOME/bin/xpra"; echo "$HOME"`))
		defer d.run(t, "rm", "-r", home+"/bin")
		expect(t, nested, "the directory "+home+" contains Xpra together with other files, to which the X server must not have access. Install Xpra in a directory of its own",
			"PATH="+home+"/bin:"+os.Getenv("PATH"))
	})
	check.nothingRemains()
}

// testRemoteDisplay runs two sessions at the same time on a computer without an X server, whose user has logged in with SSH. The end
// of the first one must not affect the second one.
func (d *desktop) testRemoteDisplay(t *testing.T) {
	if !privileged() {
		t.Skip("only root can remove the directory with the sockets")
	}
	t.Setenv("DISPLAY", d.forwardDisplay(t))
	original := xorgSockets + "-original"
	if err := os.Rename(xorgSockets, original); err != nil {
		t.Fatal(err)
	}
	defer func() {
		os.Remove(xorgSockets)
		if err := os.Rename(original, xorgSockets); err != nil {
			t.Error(err)
		}
	}()
	check := newLeakCheck(t, runtimeDir(t))
	var sessions []*frontEnd
	for _, name := range []string{"first", "second"} {
		addProfile(t, name, `{"sandbox": {"gui": true}, "run": {"command": "xclock -title `+name+` & echo ready; wait"}}`)
		f := d.startSession(t, name)
		d.awaitWindow(f, name+" (pallium)")
		sessions = append(sessions, f)
	}
	sessions[0].end()
	expectText(t, execIn(t, "second", "xwininfo -name second > /dev/null; ls "+xorgSockets), "X77\n")
	sessions[1].end()
	check.nothingRemains()

	// A single session removes the directory again.
	if err := os.Remove(xorgSockets); err != nil {
		t.Fatal(err)
	}
	f := startPallium(t, "exec", `{"sandbox": {"gui": true}}`, "sh", "-c", "ls "+xorgSockets+"; exec sleep 1302")
	f.patience = desktopTime
	f.waitForText("X77\n")
	f.end()
	expectText(t, f.text(), "X77\n")
	expectMissing(t, xorgSockets)
}

// testUnexpectedEnd ends parts of a session whose programs see the files of the host.
func (d *desktop) testUnexpectedEnd(t *testing.T) {
	check := d.newSessionCheck(t)
	path := addProfile(t, "ending", `{"sandbox": {"gui": true}, "run": {"command": "xclock -title clock & echo ready; wait"}}`)
	address := d.forwardDisplay(t)
	t.Setenv("DISPLAY", address)
	f := d.startSession(t, "ending")
	d.awaitWindow(f, "clock (pallium)")
	d.testHostSocket(t, "ending", strings.TrimPrefix(address, "localhost"))

	// The part of Xpra that shows the windows ends if it loses its display, for example. This does not affect the programs.
	client, err := strconv.Atoi(strings.TrimSpace(d.run(t, "pgrep", "--full", "xpra attach")))
	if err != nil {
		t.Fatal(err)
	}
	kill(t, client, syscall.SIGKILL)
	f.waitForText("Programs cannot show windows any more.")
	expectText(t, execIn(t, "ending", "xwininfo -name clock > /dev/null; echo works"), "works\n")

	kill(t, stateOf(t, path, 0).PID, syscall.SIGKILL)
	if status := f.wait(); status != 1 {
		t.Errorf("got the status %d after the end of the supervisor", status)
	}
	check.nothingRemainsSoon(files)
	pallium(t, "exec", "{}", "true").expect(t, 0, "", "") // The next session removes the files.
	check.nothingRemains()
}

// forwardDisplay makes the display of the user available at a TCP port, like SSH does it on another computer, and returns its address.
func (d *desktop) forwardDisplay(t *testing.T) string {
	t.Helper()
	const number = 77
	listener, err := net.Listen("tcp", fmt.Sprint("127.0.0.1:", 6000+number))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("unix", "@"+d.socket()) // This also works without the directory.
			if err != nil {
				client.Close()
				continue
			}
			for _, direction := range [][2]net.Conn{{client, server}, {server, client}} {
				go func() {
					io.Copy(direction[0], direction[1])
					client.Close()
					server.Close()
				}()
			}
		}
	}()
	address := fmt.Sprintf("localhost:%d", number)
	d.run(t, "xauth", "add", address, "MIT-MAGIC-COOKIE-1", hex.EncodeToString(d.cookie))
	return address
}
