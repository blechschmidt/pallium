package gui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
)

func TestStep(t *testing.T) {
	s := newStep()
	interruption, failure := errors.New("interruption"), errors.New("failure")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(interruption)
	if err := s.wait(ctx); err != interruption {
		t.Errorf("got the error %v before the end, want %v", err, interruption)
	}
	s.end(failure)
	for range 2 {
		if err := s.wait(t.Context()); err != failure {
			t.Errorf("got the error %v, want %v", err, failure)
		}
	}
}

func TestPin(t *testing.T) {
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	listener, err := net.Listen("unix", path("socket"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := errors.Join(os.WriteFile(path("file"), nil, 0o600), os.Symlink("socket", path("link"))); err != nil {
		t.Fatal(err)
	}
	if err := pin(path("socket"), path("pinned")); err != nil {
		t.Fatal(err)
	}
	// What happens to the first path afterwards does not matter.
	if err := errors.Join(os.Remove(path("socket")), os.Symlink("file", path("socket"))); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", path("pinned"))
	if err != nil {
		t.Fatalf("the second path does not lead to the socket: %v", err)
	}
	conn.Close()
	for name, want := range map[string]string{
		"file": path("file") + " is not a socket", "link": path("link") + " is not a socket", "missing": "no such file or directory",
	} {
		if err := pin(path(name), path("pinned "+name)); err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%s: got the error %v, want %q", name, err, want)
		}
	}
}

// TestAttach checks the start of the client. Shell scripts take its place, and a socket that of the server.
func TestAttach(t *testing.T) {
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	attach := func(script string) (*nested, error) {
		t.Helper()
		if err := os.WriteFile(path("xpra"), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		n := &nested{ // The client has the identity of the current process.
			Display: &Display{Settings: Settings{Root: true}, directory: directory}, path: path("xpra"),
			server: &serverProgram{Process: new(netns.Process)},
		}
		return n, n.attach(t.Context(), files{private: path("server"), client: path("client")})
	}
	if err := os.Mkdir(path("server"), 0o700); err != nil {
		t.Fatal(err)
	}
	// As with Xpra, the file exists before the server accepts connections. The client must not start earlier.
	server, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(server)
	if err := unix.Bind(server, &unix.SockaddrUnix{Name: path("server/socket")}); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(2*interval, func() { unix.Listen(server, 1) })
	n, err := attach(`{ echo "$@"; pwd; ls -d /proc/self/fd/3/server; } > "${0%/*}/seen" 2>&1; echo "Attached to the server"; exec sleep 1000`)
	if err != nil {
		t.Fatal(err)
	}
	defer n.client.Stop(clientGrace)
	conn, _, err := unix.Accept(server)
	if err != nil {
		t.Fatalf("the client has started before the server accepted connections: %v", err)
	}
	unix.Close(conn)
	const want = "attach socket:///proc/self/fd/3/server/socket\n/\n/proc/self/fd/3/server\n"
	if seen, err := os.ReadFile(path("seen")); err != nil || string(seen) != want {
		t.Errorf("the client has seen %q (%v), want %q", seen, err, want)
	}

	_, err = attach("echo 'the reason' >&2; exit 5")
	if want := "The client of Xpra has ended: exit status 5\nthe reason"; err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %q", err, want)
	}
}

func TestInstallation(t *testing.T) {
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	if err := errors.Join(os.Mkdir(path("jane"), 0o700), os.Symlink("jane", path("link"))); err != nil {
		t.Fatal(err)
	}
	const home = "/home/jane"
	for _, test := range []struct{ path, home, want string }{
		{"/usr/bin/xpra", home, "/usr"}, {"/usr/local/bin/xpra", home, "/usr/local"}, {"/bin/xpra", home, "/bin"},
		{"/usr/bin/xpra", "/usr/share/service", "/usr"}, {"/opt/bin/xpra", "/", "/opt"}, {"/opt/bin/xpra", "", "/opt"},
		{"/opt/xpra/bin/xpra", home, "/opt/xpra"}, {"/opt/xpra/xpra", home, "/opt/xpra"},
		{"/nix/store/abc-xpra/bin/xpra", home, "/nix/store"}, {"/gnu/store/abc-xpra/bin/xpra", home, "/gnu/store"},
		{home + "/programs/xpra/bin/xpra", home, home + "/programs/xpra"}, {"/home/jane2/bin/xpra", home, "/home/jane2"},
		{"/home/jan/bin/xpra", home, "/home/jan"},
		{path("jane/xpra/bin/xpra"), path("link"), path("jane/xpra")},
		// In these directories, there could be anything.
		{home + "/bin/xpra", home, ""}, {home + "/xpra", home, ""}, {home + "/.local/bin/xpra", home, ""}, {"/home/bin/xpra", home, ""},
		{"/xpra", home, ""}, {"/xpra", "/", ""}, {path("jane/bin/xpra"), path("link"), ""}, {path("jane/.local/bin/xpra"), path("link"), ""},
	} {
		got, err := installation(test.path, test.home)
		if got != test.want || (err == nil) != (test.want != "") {
			t.Errorf("%s with the home directory %q: got %q (%v), want %q", test.path, test.home, got, err, test.want)
		}
	}
	const want = "the directory /home/jane contains Xpra together with other files, to which the X server must not have access. Install Xpra in a directory of its own"
	if _, err := installation(home+"/bin/xpra", home); err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %q", err, want)
	}
}

func TestDetector(t *testing.T) {
	isFound := func(d *detector) bool {
		select {
		case <-d.found:
			return true
		default:
			return false
		}
	}
	const text = "Attached to :0\nmore, and again: Attached to :0\n"
	for size := 1; size <= len(text); size++ {
		var out bytes.Buffer
		d := newDetector(attachedMessage, &out)
		for i := 0; i < len(text); i += size {
			part := text[i:min(i+size, len(text))]
			if n, err := io.WriteString(d, part); err != nil || n != len(part) {
				t.Fatalf("wrote %d of %d bytes: %v", n, len(part), err)
			}
			if want := i+len(part) >= len(attachedMessage); isFound(d) != want {
				t.Errorf("parts of %d bytes: found after %d bytes: %v, want %v", size, i+len(part), isFound(d), want)
			}
		}
		if out.String() != text {
			t.Errorf("parts of %d bytes: got %q", size, out.String())
		}
	}
	d := newDetector(attachedMessage, io.Discard)
	io.WriteString(d, "Attached\nto \n Attached  to :0")
	if isFound(d) {
		t.Error("found a text that is not there")
	}
}
