package netns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
)

// listen creates a socket for two sets of namespaces, of which only the second one works.
func listen(t *testing.T, directory string) (path string, socket *Socket) {
	t.Helper()
	path = filepath.Join(directory, "control")
	broken, file, err := ipc.Pair()
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	namespaces := []*Namespace{{control: broken}, startServer(t)}
	socket, err = Listen(path, Handler{Find: func(index int) (*Namespace, error) {
		if index < 0 || index >= len(namespaces) {
			return nil, errors.New("the index is too large")
		}
		return namespaces[index], nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return path, socket
}

func TestJoin(t *testing.T) {
	for name, directory := range map[string]string{
		"short path": t.TempDir(),
		"long path":  filepath.Join(t.TempDir(), strings.Repeat("long", 30)),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.MkdirAll(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			path, socket := listen(t, directory)
			if info, err := os.Lstat(path); err != nil || info.Mode() != fs.ModeSocket|0o600 {
				t.Errorf("got %v (%v), want a socket that only the owner can use", info.Mode(), err)
			}
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			program := Program{Args: []string{"sh", "-c", "echo joined; exit 3"}, Stdout: write}
			process, err := Join(t.Context(), path, 1, program)
			write.Close()
			if err != nil {
				t.Fatal(err)
			}
			defer process.Close()
			if output, err := io.ReadAll(read); err != nil || string(output) != "joined\n" {
				t.Errorf("got the output %q (%v)", output, err)
			}
			if status, err := process.Wait(); err != nil || status.ExitStatus() != 3 {
				t.Errorf("got the status %x (%v), want the exit status 3", status, err)
			}

			_, err = Join(t.Context(), path, 2, program)
			if want := "cannot join the session: the index is too large"; err == nil || err.Error() != want {
				t.Errorf("got the error %v, want %q", err, want)
			}
			if _, err := Join(t.Context(), path, 1, Program{Args: []string{"nonexistent"}}); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("got the error %v for a missing program", err)
			}

			running, err := Join(t.Context(), path, 1, Program{Args: []string{"sleep", "60"}})
			if err != nil {
				t.Fatal(err)
			}
			defer running.Close()
			if err := socket.Close(); err != nil {
				t.Error(err)
			}
			if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the socket still exists: %v", err)
			}
			select {
			case <-running.Done():
				t.Error("a program has ended together with the socket")
			case <-time.After(50 * time.Millisecond):
			}
			if _, err := Join(t.Context(), path, 1, program); !errors.Is(err, ErrNotRunning) {
				t.Errorf("got the error %v without a socket, want %v", err, ErrNotRunning)
			}
		})
	}
}

// TestJoinDenied checks that a client cannot join without proving that it is outside of the namespaces.
func TestJoinDenied(t *testing.T) {
	path, socket := listen(t, t.TempDir())
	defer socket.Close()
	const want = "the session belongs to another PID namespace"
	for name, file := range map[string]string{"no file": "", "other namespace": "/proc/self/ns/net", "other file": "/dev/null"} {
		connection, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		conn := ipc.NewConn(connection.(*net.UnixConn))
		defer conn.Close()
		var files []*os.File
		if file != "" {
			opened, err := os.Open(file)
			if err != nil {
				t.Fatal(err)
			}
			defer opened.Close()
			files = append(files, opened)
		}
		if err := conn.Send(clientRequest{Action: actionStart, Index: 1}, files...); err != nil {
			t.Fatal(err)
		}
		var response clientResponse
		if _, err := conn.Receive(&response, 0); err != nil || response.Error == nil || response.Error.Message != want {
			t.Errorf("%s: got %+v (%v), want the error %q", name, response, err, want)
		}
		if _, err := conn.Receive(&response, 0); err != io.EOF {
			t.Errorf("%s: the connection remains open: %v", name, err)
		}
	}
}

// TestJoinRejected checks that a client reports the reason even if the supervisor has not waited for its request.
func TestJoinRejected(t *testing.T) {
	client, file, err := ipc.Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	supervisor, err := ipc.FromFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Send(clientResponse{Error: ipc.NewError(errors.New("reason"))}); err != nil {
		t.Fatal(err)
	}
	supervisor.Close()
	if _, err := exchange(t.Context(), client, clientRequest{Action: actionStart}); err == nil || err.Error() != "reason" {
		t.Errorf("got the error %v, want the reason", err)
	}
	if _, err := exchange(t.Context(), client, clientRequest{Action: actionStart}); err != ErrNotRunning {
		t.Errorf("got the error %v without an answer, want %v", err, ErrNotRunning)
	}
}

// TestSocketClose checks that a client that does not send a request in time cannot delay the end of a session.
func TestSocketClose(t *testing.T) {
	path, socket := listen(t, t.TempDir())
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	conn := ipc.NewConn(client.(*net.UnixConn))
	defer conn.Close()
	time.Sleep(50 * time.Millisecond) // The socket has to accept the client before it is closed.
	start := time.Now()
	if err := socket.Close(); err != nil {
		t.Error(err)
	}
	if waited := time.Since(start); waited > requestTimeout/2 {
		t.Errorf("the socket was closed only after %v", waited)
	}
	if _, err := exchange(t.Context(), conn, clientRequest{Action: actionStart, Index: 1}); err != ErrNotRunning {
		t.Errorf("got the error %v, want %v", err, ErrNotRunning)
	}
}

// TestOpenRoot uses the current process in place of an init process.
func TestOpenRoot(t *testing.T) {
	proc, err := os.Open("/proc/self")
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Close()
	path := filepath.Join(t.TempDir(), "control")
	socket, err := Listen(path, Handler{Find: func(index int) (*Namespace, error) {
		if index != -1 {
			return nil, errors.New("the index is invalid")
		}
		return &Namespace{proc: proc}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	root, err := OpenRoot(t.Context(), path, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if want, err := os.Stat("/"); err != nil || !isSameFile(root, want) {
		t.Errorf("got the wrong directory (%v)", err)
	}
	if _, err := OpenRoot(t.Context(), path, 0); err == nil || err.Error() != "cannot access the files of the session: the index is invalid" {
		t.Errorf("got the error %v for an invalid index", err)
	}
	// After the end of the init process
	proc.Close()
	if _, err := OpenRoot(t.Context(), path, -1); err == nil ||
		!strings.Contains(err.Error(), "cannot open the root directory of the namespaces: ") {
		t.Errorf("got the error %v without a process", err)
	}
}

// TestProcessEnded checks that a file in /proc cannot belong to another process that has the same ID later.
func TestProcessEnded(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc, err := os.Open(fmt.Sprintf("/proc/%d", cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Close()
	namespace := &Namespace{proc: proc}
	root, err := namespace.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.Close()
	cmd.Process.Kill()
	cmd.Wait()
	if _, err := namespace.OpenRoot(); !errors.Is(err, unix.ESRCH) {
		t.Errorf("got the error %v after the end of the process, want %v", err, unix.ESRCH)
	}
}

func TestStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control")
	stopped := make(chan struct{}, 1)
	socket, err := Listen(path, Handler{Stop: func() { stopped <- struct{}{} }})
	if err != nil {
		t.Fatal(err)
	}
	if err := Stop(t.Context(), path); err != nil {
		t.Error(err)
	}
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Error("the session has not been stopped")
	}
	conn, _, err := requestSession(t.Context(), path, clientRequest{Action: "unknown"})
	if err == nil {
		conn.Close()
	}
	if want := `the session does not support the request "unknown"`; err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %q", err, want)
	}
	if err := socket.Close(); err != nil {
		t.Error(err)
	}
	if err := Stop(t.Context(), path); !errors.Is(err, ErrNotRunning) {
		t.Errorf("got the error %v without a session, want %v", err, ErrNotRunning)
	}
}

func TestStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	listener.Close()
	if _, err := Join(t.Context(), path, 0, Program{Args: []string{"true"}}); !errors.Is(err, ErrNotRunning) {
		t.Errorf("got the error %v, want %v", err, ErrNotRunning)
	}
	if socket, err := Listen(path, Handler{}); err == nil {
		socket.Close()
		t.Error("the socket of another session was replaced")
	}
}

func TestJoinTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control")
	listener, err := net.Listen("unix", path) // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := Join(ctx, path, 0, Program{Args: []string{"true"}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got the error %v, want %v", err, context.DeadlineExceeded)
	}
}
