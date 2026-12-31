package gui

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
)

func TestCreateFiles(t *testing.T) {
	disableUmask(t)
	home := t.TempDir()
	if err := os.Chmod(filepath.Dir(home), 0o755); err != nil { // The owner reads the configuration in it.
		t.Fatal(err)
	}
	// Xpra itself has saved in this file that OpenGL works, which is possibly not true any more.
	saved := filepath.Join(home, ".config/xpra/conf.d/90_configure_tool.conf")
	if err := errors.Join(os.MkdirAll(filepath.Dir(saved), 0o755), os.WriteFile(saved, []byte("opengl = True\n"), 0o644)); err != nil {
		t.Fatal(err)
	}
	setEnvironment(t, "HOME="+home, "TMPDIR="+os.TempDir())
	owner := sandbox.Account{UID: os.Getuid(), GID: os.Getgid()}
	t.Run("current user", func(t *testing.T) { testCreateFiles(t, owner) })
	t.Run("another user", func(t *testing.T) { // for example the one who has called sudo
		if owner.UID != 0 {
			t.Skip("this requires root privileges")
		}
		testCreateFiles(t, sandbox.Account{UID: 12345, GID: 12346, User: &netns.User{UID: 12345, GID: 12346}})
	})
}

func testCreateFiles(t *testing.T, owner sandbox.Account) {
	directory, isRoot := t.TempDir(), os.Getuid() == 0
	program := filepath.Join(t.TempDir(), "<xpra>")
	link := filepath.Join(t.TempDir(), "xpra")
	if err := errors.Join(os.WriteFile(program, nil, 0o755), os.Symlink(program, link)); err != nil {
		t.Fatal(err)
	}
	n := &nested{
		Display: &Display{Settings: Settings{Root: isRoot, Owner: owner}, directory: directory}, path: link, cookie: []byte("of the user"),
	}
	f, err := n.createFiles([]byte("of the session"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]fs.FileMode{
		".": fs.ModeDir | 0o755, "etc": fs.ModeDir | 0o755,
		"client": fs.ModeDir | 0o700, "client/xpra.conf": 0o600, "client/authority": 0o600, "client/apport-ignore.xml": 0o600,
		"server": fs.ModeDir | 0o700, "server/xpra.conf": 0o600, "server/authority": 0o600,
		"sockets": fs.ModeDir | 0o700, "sockets/x": fs.ModeDir | fs.ModeSticky | 0o777,
	}
	if f.pixels != "" { // It only exists if there is enough space.
		want["pixels"] = 0o600
	}
	if f.server.UID == 0 || owner.UID == 0 && f.pixels != "" { // The server must not be able to do anything else as root.
		t.Errorf("got the files %+v", f)
	}
	os.Chmod(directory, 0o755)
	got := make(map[string]fs.FileMode)
	err = fs.WalkDir(os.DirFS(directory), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		got[name] = info.Mode()
		want := os.Getuid()
		switch part, _, _ := strings.Cut(name, "/"); part {
		case "server":
			want = f.server.UID
		case "client", "pixels":
			want = owner.UID
		}
		if uid := int(info.Sys().(*syscall.Stat_t).Uid); uid != want {
			t.Errorf("%s belongs to the user %d, want %d", name, uid, want)
		}
		return nil
	})
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("got the files %v (%v), want %v", got, err, want)
	}
	for part, test := range map[string]struct {
		cookie  string
		options []string
		private string // the last option if there is no file for the content of the windows
	}{
		"server": {"of the session", []string{"bind = /run/xpra/socket", "log-dir = /run/xpra", "mmap = /run/pixels"}, "mmap = yes"},
		"client": {"of the user", []string{"bind = none", "socket-dirs = /proc/self/fd/3/client", "mmap = /proc/self/fd/3/pixels"}, "mmap = no"},
	} {
		entries, err := readAuthority(filepath.Join(directory, part, "authority"))
		if cookie := findCookie(entries, place{hostname: "computer"}); err != nil || string(cookie) != test.cookie {
			t.Errorf("the %s has the cookie %q (%v)", part, cookie, err)
		}
		content, err := os.ReadFile(filepath.Join(directory, part, "xpra.conf"))
		if err != nil {
			t.Fatal(err)
		}
		if f.pixels == "" {
			test.options[2] = test.private
		}
		lines := strings.Split(string(content), "\n")
		for _, option := range append(test.options, "title = @title@ (pallium)", "opengl = no") {
			if !slices.Contains(lines, option) {
				t.Errorf("the configuration of the %s does not contain %q:\n%s", part, option, content)
			}
		}
		if slices.Contains(lines, "opengl = True") {
			t.Errorf("the option of the user for OpenGL still applies to the %s:\n%s", part, content)
		}
	}

	content, err := os.ReadFile(filepath.Join(directory, "client/apport-ignore.xml"))
	escaped := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(program)
	if want := `<apport><ignore program="` + escaped + `" mtime="9223372036854775807"></ignore></apport>`; err != nil || string(content) != want {
		t.Errorf("got the file %s for apport (%v), want %s", content, err, want)
	}

	n.cookie, n.directory = nil, t.TempDir() // The X server of the user does not need a cookie.
	if _, err := n.createFiles([]byte("of the session")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(n.directory, "client/authority")); !os.IsNotExist(err) {
		t.Errorf("got the error %v for a file with an empty cookie", err)
	}
}

func TestHandOver(t *testing.T) {
	directory := t.TempDir()
	if err := errors.Join(os.MkdirAll(filepath.Join(directory, "a/b"), 0o700), os.WriteFile(filepath.Join(directory, "a/file"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(directory, "link")); err != nil {
		t.Fatal(err)
	}
	// The kernel reports in which order the owners change, even if the new one is the previous one.
	watcher, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(watcher)
	paths := make(map[int32]string)
	for _, path := range []string{directory, directory + "/a", directory + "/a/b", directory + "/a/file", directory + "/link"} {
		watch, err := unix.InotifyAddWatch(watcher, path, unix.IN_ATTRIB|unix.IN_DONT_FOLLOW)
		if err != nil {
			t.Fatal(err)
		}
		paths[int32(watch)] = strings.TrimPrefix(path, directory)
	}
	if err := handOver(directory, &netns.User{UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		t.Fatal(err)
	}
	events := make([]byte, 4096)
	n, err := unix.Read(watcher, events)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for events = events[:n]; len(events) > 0; {
		length := unix.SizeofInotifyEvent + int(order.Uint32(events[12:]))
		if length == unix.SizeofInotifyEvent { // Otherwise, the event is that of a directory for one of its entries.
			got = append(got, paths[int32(order.Uint32(events))])
		}
		events = events[length:]
	}
	if want := []string{"/link", "/a/file", "/a/b", "/a", ""}; !slices.Equal(got, want) {
		t.Errorf("the files change in the order %q, want %q", got, want)
	}
	if err := handOver(filepath.Join(directory, "missing"), nil); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got the error %v for a missing directory", err)
	}
}

func TestCreatePixels(t *testing.T) {
	disableUmask(t)
	path := filepath.Join(t.TempDir(), "pixels")
	got, err := createPixels(path, nil)
	if err != nil || got == "" {
		t.Skipf("there is not enough space for the file (%v)", err)
	}
	info, err := os.Stat(path)
	if err != nil || got != path || info.Mode() != 0o600 || info.Size() < minPixels || info.Size() > maxPixels {
		t.Errorf("got %q with %d bytes and the mode %v (%v)", got, info.Size(), info.Mode(), err)
	}
	if _, err := createPixels(filepath.Join(path, "pixels"), nil); err == nil {
		t.Error("a missing directory is no error")
	}
	for available, want := range map[uint64]int64{0: 0, 2*minPixels - 1: 0, 2 * minPixels: minPixels, 300 << 20: 150 << 20, 1 << 40: maxPixels} {
		if got := sizeOfPixels(available); got != want {
			t.Errorf("got the size %d with %d bytes of memory, want %d", got, available, want)
		}
	}
}

func TestServerEnvironment(t *testing.T) {
	setEnvironment(t, "PATH=/bin", "LANG=de_DE.UTF-8", "LC_TIME=C", "TZ=UTC", "DISPLAY=:0", "WAYLAND_DISPLAY=wayland-0", "XAUTHORITY=/cookie",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/bus", "TOKEN=secret", "HOME=/home/jane", "USER=jane", "XDG_RUNTIME_DIR=/run/user/1000")
	account := sandbox.Account{Name: "xpra", Home: "/home/xpra", RuntimeDir: "/run/user/1"}
	got := slices.Sorted(slices.Values(serverEnvironment(account)))
	want := []string{
		"HOME=/home/xpra", "LANG=de_DE.UTF-8", "LC_TIME=C", "LOGNAME=xpra", "PATH=/bin", "TZ=UTC", "USER=xpra", "XAUTHORITY=/run/xpra/authority",
		"XDG_RUNTIME_DIR=/run/user/1", "XPRA_OPAQUE_REGION=0", "XPRA_USER_CONF_DIRS=/run/xpra", "XPRA_USE_RENCODEPLUS=0",
		"XPRA_USE_RENCODER=0",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestClientEnvironment(t *testing.T) {
	setEnvironment(t, "DISPLAY=unix:0", "WAYLAND_DISPLAY=wayland-0", "XAUTHORITY=/cookie", "GDK_BACKEND=wayland", "HOME=/home/jane", "TOKEN=secret")
	n := &nested{Display: &Display{}, outer: display{number: 0, screen: 1}}
	check := func(want ...string) {
		t.Helper()
		got := slices.Sorted(slices.Values(n.clientEnvironment(files{client: "/session/client"})))
		want = append(want, "DISPLAY=:0.1", "GDK_BACKEND=x11", "HOME=/home/jane", "TOKEN=secret", "XDG_SESSION_TYPE=x11",
			"XPRA_OPAQUE_REGION=0", "XPRA_USER_CONF_DIRS=/session/client", "XPRA_USE_RENCODER=0", "XPRA_USE_RENCODEPLUS=0",
			"XPRA_ICON_OVERLAY=0", "APPORT_IGNORE_FILE=/session/client/apport-ignore.xml")
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	check("XAUTHORITY=/cookie")
	n.cookie = []byte("secret")
	check("XAUTHORITY=/session/client/authority")
}
