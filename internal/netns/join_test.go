package netns

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	socket, err = Listen(path, func(index int) (*Namespace, error) {
		if index < 0 || index >= len(namespaces) {
			return nil, errors.New("the index is too large")
		}
		return namespaces[index], nil
	})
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
			if _, err := Join(t.Context(), path, 1, program); !errors.Is(err, errNotRunning) {
				t.Errorf("got the error %v without a socket, want %v", err, errNotRunning)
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
		if err := conn.Send(joinRequest{Index: 1}, files...); err != nil {
			t.Fatal(err)
		}
		var response joinResponse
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
	if err := supervisor.Send(joinResponse{Error: ipc.NewError(errors.New("reason"))}); err != nil {
		t.Fatal(err)
	}
	supervisor.Close()
	if err := requestNamespace(t.Context(), client, 0); err == nil || err.Error() != "reason" {
		t.Errorf("got the error %v, want the reason", err)
	}
	if err := requestNamespace(t.Context(), client, 0); err != errNotRunning {
		t.Errorf("got the error %v without an answer, want %v", err, errNotRunning)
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
	if waited := time.Since(start); waited > joinTimeout/2 {
		t.Errorf("the socket was closed only after %v", waited)
	}
	if err := requestNamespace(t.Context(), conn, 1); err != errNotRunning {
		t.Errorf("got the error %v, want %v", err, errNotRunning)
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
	if _, err := Join(t.Context(), path, 0, Program{Args: []string{"true"}}); !errors.Is(err, errNotRunning) {
		t.Errorf("got the error %v, want %v", err, errNotRunning)
	}
	if socket, err := Listen(path, nil); err == nil {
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
