package netns

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// newPipe returns both ends of a pipe.
func newPipe(t *testing.T) (read, write *os.File) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { read.Close(); write.Close() })
	return read, write
}

// newConnection returns both ends of a connection as files that other processes can inherit.
func newConnection(t *testing.T, network, address string) (own net.Conn, file *os.File) {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	other, err := net.Dial(network, listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if own, err = listener.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { own.Close() })
	file, err = other.(interface{ File() (*os.File, error) }).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return own, file
}

func openFile(t *testing.T, path string, flags int) *os.File {
	t.Helper()
	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}

func expectContent(t *testing.T, path, want string) {
	t.Helper()
	if content, err := os.ReadFile(path); err != nil || string(content) != want {
		t.Errorf("%s contains %q (%v), want %q", filepath.Base(path), content, err, want)
	}
}

// TestStandardFiles checks that programs can use all types of files, and leave them in the state that others expect.
func TestStandardFiles(t *testing.T) { forEachServer(t, testStandardFiles) }

func testStandardFiles(t *testing.T, n *Namespace) {
	start := func(t *testing.T, script string, stdin, stdout, stderr *os.File) *Process {
		t.Helper()
		process, err := n.Start(t.Context(), Program{
			Args: []string{"sh", "-c", script}, Env: os.Environ(), Stdin: stdin, Stdout: stdout, Stderr: stderr,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { process.Close() })
		return process
	}
	finish := func(t *testing.T, process *Process, want syscall.WaitStatus) {
		t.Helper()
		select {
		case <-process.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the program does not end")
		}
		if status, err := process.Wait(); err != nil || status != want {
			t.Errorf("got the status %x (%v), want %x", status, err, want)
		}
	}

	t.Run("position of the input", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(path, []byte("1\n2\n3\n4\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Each program continues where the previous one has stopped, including this process.
		file := openFile(t, path, os.O_RDWR)
		output, write := newPipe(t)
		file.Seek(2, io.SeekStart)
		for _, want := range []string{"2", "3"} {
			finish(t, start(t, "read -r line; echo $line", file, write, nil), 0)
			if line := readLine(t, output); line != want {
				t.Errorf("got %q, want %q", line, want)
			}
		}
		if rest, err := io.ReadAll(file); err != nil || string(rest) != "4\n" {
			t.Errorf("got the rest %q (%v)", rest, err)
		}
	})
	t.Run("position of the output", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file")
		file := openFile(t, path, os.O_CREATE|os.O_RDWR)
		file.WriteString("before\n")
		finish(t, start(t, "echo 1; echo 2 >&2; echo 3", nil, file, file), 0)
		file.WriteString("after\n")
		expectContent(t, path, "before\n1\n2\n3\nafter\n")
	})
	t.Run("different files", func(t *testing.T) {
		directory := t.TempDir()
		first, second := openFile(t, directory+"/first", os.O_CREATE|os.O_WRONLY), openFile(t, directory+"/second", os.O_CREATE|os.O_WRONLY|os.O_APPEND)
		// The program that uses the second file for both appends to it, as long as another one still writes.
		second.WriteString("0\n")
		finish(t, start(t, "echo 1; echo 2 >&2", nil, first, second), 0)
		finish(t, start(t, "echo 3; echo 4 >&2", nil, second, first), 0)
		expectContent(t, first.Name(), "1\n4\n")
		expectContent(t, second.Name(), "0\n2\n3\n")
	})
	t.Run("same file with other flags", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file")
		first := openFile(t, path, os.O_CREATE|os.O_WRONLY)
		first.WriteString("0000\n")
		second := openFile(t, path, os.O_WRONLY|os.O_APPEND)
		first.Seek(0, io.SeekStart)
		finish(t, start(t, "printf 1; printf 2 >&2", nil, first, second), 0)
		expectContent(t, path, "1000\n2")
	})
	t.Run("pipe", func(t *testing.T) {
		// What a program does not read remains for others. The settings of the pipe do not change either.
		read, write := newPipe(t)
		write.WriteString("1\n2\n")
		output, outputWrite := newPipe(t)
		for _, file := range []*os.File{read, outputWrite} {
			if err := unix.SetNonblock(int(file.Fd()), false); err != nil {
				t.Fatal(err)
			}
		}
		process := start(t, "read -r line; echo $line; read -r line; echo $line; exec sleep 60", read, outputWrite, outputWrite)
		for _, want := range []string{"1", "2"} {
			if line := readLine(t, output); line != want {
				t.Errorf("got %q, want %q", line, want)
			}
		}
		for _, file := range []*os.File{read, outputWrite} {
			if flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0); err != nil || flags&unix.O_NONBLOCK != 0 {
				t.Errorf("got the flags %#x (%v)", flags, err)
			}
		}
		process.Signal(unix.SIGTERM)
		finish(t, process, syscall.WaitStatus(unix.SIGTERM))
		write.WriteString("3\n")
		finish(t, start(t, "read -r line; echo $line", read, outputWrite, nil), 0)
		if line := readLine(t, output); line != "3" {
			t.Errorf("got %q", line)
		}
	})
	t.Run("nobody reads", func(t *testing.T) {
		for name, script := range map[string]string{"stdout": "while :; do echo; done 2>/dev/null", "both": "while :; do echo >&2; done"} {
			read, write := newPipe(t)
			process := start(t, script, nil, write, write)
			write.Close()
			readLine(t, read)
			read.Close()
			t.Log(name)
			finish(t, process, syscall.WaitStatus(unix.SIGPIPE))
		}
		// Errors are a decision of the program.
		read, write := newPipe(t)
		result, resultWrite := newPipe(t)
		process := start(t, "trap '' PIPE; while echo; do :; done; echo end >&2; exit 3", nil, write, resultWrite)
		write.Close()
		read.Close()
		resultWrite.Close()
		finish(t, process, 3<<8)
		if content, err := io.ReadAll(result); err != nil || !strings.HasSuffix(string(content), "end\n") {
			t.Errorf("got %q (%v)", content, err)
		}
	})
	for name, address := range map[string]string{"unix": filepath.Join(t.TempDir(), "socket"), "tcp": "127.0.0.1:0"} {
		t.Run(name, func(t *testing.T) {
			own, file := newConnection(t, name, address)
			own.Write([]byte("input\n"))
			process := start(t, "read -r line; echo got $line; echo error >&2; read -r line; echo then $line; cat; echo end", file, file, file)
			file.Close()
			own.Write([]byte("more\nrest\n"))
			own.(interface{ CloseWrite() error }).CloseWrite()
			if output, err := io.ReadAll(own); err != nil || string(output) != "got input\nerror\nthen more\nrest\nend\n" {
				t.Errorf("got %q (%v)", output, err)
			}
			finish(t, process, 0)
		})
	}
	t.Run("closed by the program", func(t *testing.T) {
		// Nobody else keeps the files open, so the processes at the other ends notice this.
		input, inputWrite := newPipe(t)
		read, write := newPipe(t)
		process := start(t, "echo output; exec sleep 60 <&- >&- 2>&-", input, write, write)
		input.Close()
		write.Close()
		read.SetReadDeadline(time.Now().Add(10 * time.Second))
		if output, err := io.ReadAll(read); err != nil || string(output) != "output\n" {
			t.Errorf("got %q (%v)", output, err)
		}
		if _, err := inputWrite.WriteString("lost"); !errors.Is(err, unix.EPIPE) {
			t.Errorf("got the error %v from writing to the input", err)
		}
		process.Signal(unix.SIGTERM)
		finish(t, process, syscall.WaitStatus(unix.SIGTERM))
	})
	t.Run("rest of a script", func(t *testing.T) {
		// Like "ssh host sh" with a script as the input: the program must not take away what follows.
		own, file := newConnection(t, "unix", filepath.Join(t.TempDir(), "socket"))
		own.Write([]byte("next command\n"))
		finish(t, start(t, "true", file, nil, nil), 0)
		if line := readLine(t, file); line != "next command" {
			t.Errorf("got the rest %q", line)
		}
	})
	t.Run("background", func(t *testing.T) {
		// The program ends before another one that uses its output. This one can still write.
		fifo := filepath.Join(t.TempDir(), "fifo")
		if err := unix.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		read, write := newPipe(t)
		process := start(t, "(read -r line < '"+fifo+"'; echo $line; echo error >&2) & echo started", nil, write, write)
		write.Close()
		finish(t, process, 0)
		process.Close()
		if line := readLine(t, read); line != "started" {
			t.Errorf("got %q", line)
		}
		openFile(t, fifo, os.O_WRONLY).WriteString("later\n")
		if rest, err := io.ReadAll(read); err != nil || string(rest) != "later\nerror\n" {
			t.Errorf("got %q (%v)", rest, err)
		}
	})
	t.Run("busy background", func(t *testing.T) {
		// The end of the program is known although others go on writing as fast as they can.
		file := openFile(t, os.DevNull, os.O_WRONLY)
		read, write := newPipe(t)
		go io.Copy(file, read)
		process := start(t, "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done & exit 4", nil, write, write)
		finish(t, process, 4<<8)
	})
	t.Run("large", func(t *testing.T) {
		directory := t.TempDir()
		content := strings.Repeat("0123456789abcde\n", 200_000)
		if err := os.WriteFile(directory+"/in", []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		in, out := openFile(t, directory+"/in", os.O_RDONLY), openFile(t, directory+"/out", os.O_CREATE|os.O_WRONLY)
		finish(t, start(t, "cat; echo end >&2", in, out, out), 0)
		expectContent(t, out.Name(), content+"end\n")
	})
}

// endedProgram is a program that has already ended.
type endedProgram struct{ programControl }

func (endedProgram) wait() programResponse { return exited(0) }

// TestFinishOutput checks what happens if a program ends before the relay has noticed its last output.
func TestFinishOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	for name, target := range map[string]func(write *os.File) *os.File{
		"rest": func(*os.File) *os.File { return openFile(t, path, os.O_CREATE|os.O_WRONLY) },
		// Everything that has been read is in the pipe again, as if another process went on writing.
		"never empty": func(write *os.File) *os.File { return write },
	} {
		t.Run(name, func(t *testing.T) {
			read, write := newPipe(t)
			write.WriteString("output")
			result := make(chan error, 1)
			relays := []*outputRelay{{pipe: read, file: target(write)}}
			go func() {
				response := wrappedProgram{endedProgram{}, &wrapper{out: relays}}.wait()
				result <- response.Error.Err()
			}()
			select {
			case err := <-result:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("it does not end")
			}
		})
	}
	expectContent(t, path, "output")
}

// TestUnwritableOutput checks the message if only pallium notices that the output is lost.
func TestUnwritableOutput(t *testing.T) {
	n := startServer(t, "guest")
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	process, err := n.Start(t.Context(), Program{Args: []string{"echo", "lost"}, Env: os.Environ(), Stdout: openFile(t, path, os.O_RDONLY)})
	if err != nil {
		t.Fatal(err)
	}
	defer process.Close()
	const want = "cannot write the output of the program: bad file descriptor"
	if _, err := process.Wait(); err == nil || err.Error() != want || !errors.Is(err, unix.EBADF) {
		t.Errorf("got the error %v, want %s", err, want)
	}
}
