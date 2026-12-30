package netns

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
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
	t.Run("pipe of another user", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can open the pipes of all users")
		}
		read, write := newPipe(t)
		if err := read.Chmod(0); err != nil { // As if it belonged to somebody else, it cannot be opened again.
			t.Fatal(err)
		}
		output, outputWrite := newPipe(t)
		process := start(t, "read -r line; echo $line; read -r line; echo $line; echo error >&2; exec sleep 60", read, outputWrite, outputWrite)
		for _, line := range []string{"1\n", "2\n3\n"} { // The program waits for the second line.
			write.WriteString(line)
			time.Sleep(50 * time.Millisecond)
		}
		for _, want := range []string{"1", "2", "error"} {
			if line := readLine(t, output); line != want {
				t.Errorf("got %q, want %q", line, want)
			}
		}
		process.Signal(unix.SIGTERM)
		finish(t, process, syscall.WaitStatus(unix.SIGTERM))
		if line := readLine(t, read); line != "3" {
			t.Errorf("got the rest %q", line)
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
			output := bufio.NewReader(own)
			for _, want := range []string{"got input\n", "error\n"} {
				if line, err := output.ReadString('\n'); err != nil || line != want {
					t.Errorf("got %q (%v), want %q", line, err, want)
				}
			}
			time.Sleep(100 * time.Millisecond) // By then, the program waits.
			own.Write([]byte("more\nrest\n"))
			own.(interface{ CloseWrite() error }).CloseWrite()
			if rest, err := io.ReadAll(output); err != nil || string(rest) != "then more\nrest\nend\n" {
				t.Errorf("got the rest %q (%v)", rest, err)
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
		// The kernel can close the input a moment later than the output.
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, err := inputWrite.WriteString("lost"); errors.Is(err, unix.EPIPE) {
				break
			} else if err != nil || time.Now().After(deadline) {
				t.Fatalf("got the error %v from writing to the input", err)
			}
		}
		process.Signal(unix.SIGTERM)
		finish(t, process, syscall.WaitStatus(unix.SIGTERM))
	})
	for name, address := range map[string]string{"unix": filepath.Join(t.TempDir(), "socket"), "tcp": "127.0.0.1:0"} {
		t.Run("rest of a script/"+name, func(t *testing.T) {
			// Like "ssh host sh" with a script as the input: the program must not take away what follows, or end the connection.
			own, file := newConnection(t, name, address)
			io.WriteString(own, "input\nnext command\n")
			// A process that the program leaves behind still has the same input.
			finish(t, start(t, "exec 3<&0; sleep 0.2 & read -r line; echo got $line", file, file, nil), 0)
			finish(t, start(t, "exec <&- >&-; exit 1", file, file, nil), 1<<8)
			finish(t, start(t, "true", file, file, nil), 0)
			io.WriteString(own, "last command\n")
			for _, want := range []string{"next command", "last command"} {
				if line := readLine(t, file); line != want {
					t.Errorf("got the rest %q, want %q", line, want)
				}
			}
			file.WriteString("answer\n")
			file.Close()
			if output, err := io.ReadAll(own); err != nil || string(output) != "got input\nanswer\n" {
				t.Errorf("got the output %q (%v)", output, err)
			}
		})
		t.Run("connection closed by the program/"+name, func(t *testing.T) {
			own, file := newConnection(t, name, address)
			process := start(t, "exec sleep 60 <&-", file, nil, nil)
			file.Close()
			own.SetReadDeadline(time.Now().Add(10 * time.Second))
			if output, err := io.ReadAll(own); err != nil || len(output) != 0 {
				t.Errorf("got %q (%v)", output, err)
			}
			process.Signal(unix.SIGTERM)
			finish(t, process, syscall.WaitStatus(unix.SIGTERM))
		})
	}
	t.Run("owner", func(t *testing.T) {
		// The files belong to the user, and not to the program.
		input := openFile(t, filepath.Join(t.TempDir(), "file"), os.O_CREATE|os.O_RDONLY)
		_, output := newPipe(t)
		_, connection := newConnection(t, "unix", filepath.Join(t.TempDir(), "socket"))
		files := []*os.File{input, output, connection}
		changes := func() (times []unix.Timespec) {
			for _, file := range files {
				var status unix.Stat_t
				if err := unix.Fstat(int(file.Fd()), &status); err != nil {
					t.Fatal(err)
				}
				times = append(times, status.Ctim)
			}
			return times
		}
		before := changes()
		time.Sleep(20 * time.Millisecond) // more than the resolution of the times
		finish(t, start(t, "true", input, output, connection), 0)
		finish(t, start(t, "true", connection, output, output), 0)
		if after := changes(); !slices.Equal(before, after) {
			t.Errorf("the last changes of the files were at %v, and now at %v", before, after)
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

func (endedProgram) wait(<-chan struct{}) programResponse { return exited(0) }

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
				response := wrappedProgram{endedProgram{}, &wrapper{server: new(server), out: relays}}.wait(nil)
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

// TestSlowReader checks that the output is complete if writing does not wait, because another process has changed the setting of
// the file. gVisor does this if the standard input is the same connection.
func TestSlowReader(t *testing.T) {
	own, file := newConnection(t, "unix", filepath.Join(t.TempDir(), "socket"))
	relay, program, err := newOutputRelay(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(int(file.Fd()), true); err != nil {
		t.Fatal(err)
	}
	file.Close()
	var want []byte
	for i := range uint32(1 << 20) {
		want = binary.BigEndian.AppendUint32(want, i)
	}
	go func() {
		program.Write(want)
		program.Close()
	}()
	own.SetReadDeadline(time.Now().Add(20 * time.Second))
	time.Sleep(200 * time.Millisecond) // By then, there is no space any more.
	if got, err := io.ReadAll(own); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes (%v), want %d, or they are different", len(got), err, len(want))
	}
	<-relay.done
	if err := relay.finish(); err != nil {
		t.Error(err)
	}
}

// TestInputRelay checks that several programs, one after the other, get each part of the input exactly once.
func TestInputRelay(t *testing.T) {
	var content []byte
	for i := range uint32(100_000) {
		content = binary.BigEndian.AppendUint32(content, i)
	}
	sizes := []int{0, 1, 4096, 5000, 100_001, 0, 8192, 3}
	for name, open := range map[string]func(t *testing.T) (write io.WriteCloser, file *os.File){
		"pipe": func(t *testing.T) (io.WriteCloser, *os.File) { read, write := newPipe(t); return write, read },
		"tcp":  func(t *testing.T) (io.WriteCloser, *os.File) { return newConnection(t, "tcp", "127.0.0.1:0") },
		"unix": func(t *testing.T) (io.WriteCloser, *os.File) {
			return newConnection(t, "unix", filepath.Join(t.TempDir(), "socket"))
		},
	} {
		for _, closes := range []bool{false, true} { // whether the program closes the file before its end
			t.Run(fmt.Sprintf("%s/%t", name, closes), func(t *testing.T) {
				write, file := open(t)
				go func() {
					write.Write(content)
					write.Close()
				}()
				got := make([]byte, 0, len(content))
				for _, size := range append(sizes, len(content)) { // The last one gets everything that is left.
					relay, program, err := newInputRelay(file)
					if err != nil {
						t.Fatal(err)
					}
					program.SetReadDeadline(time.Now().Add(10 * time.Second))
					n, err := io.ReadFull(program, got[len(got):min(len(got)+size, len(content))])
					if err != nil {
						t.Fatalf("got only %d of %d bytes: %v", n, size, err)
					}
					got = got[:len(got)+n]
					if size == len(content) {
						if rest, err := io.ReadAll(program); err != nil || len(rest) != 0 {
							t.Errorf("got %d more bytes (%v)", len(rest), err)
						}
					}
					if closes {
						program.Close()
						select {
						case <-relay.done:
						case <-time.After(10 * time.Second):
							t.Fatal("the relay does not end")
						}
					}
					relay.end()
					program.Close()
				}
				if !bytes.Equal(got, content) {
					t.Error("the programs have got other input than expected")
				}
			})
		}
	}
	t.Run("messages", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		file, other := os.NewFile(uintptr(fds[0]), "socket"), os.NewFile(uintptr(fds[1]), "other end")
		defer file.Close()
		other.Write(content[:10_000])
		other.Write(content[10_000:30_000])
		other.Close()
		relay, program, err := newInputRelay(file)
		if err != nil {
			t.Fatal(err)
		}
		defer program.Close()
		defer relay.end()
		if got, err := io.ReadAll(program); err != nil || !bytes.Equal(got, content[:30_000]) {
			t.Errorf("got %d bytes (%v)", len(got), err)
		}
	})
}

// TestSharedInput ends relays that wait for the same input. Nothing gets lost if none of the programs reads it.
func TestSharedInput(t *testing.T) {
	for i := range 100 {
		own, file := newConnection(t, "tcp", "127.0.0.1:0")
		var relays []*inputRelay
		for range 2 {
			relay, program, err := newInputRelay(file)
			if err != nil {
				t.Fatal(err)
			}
			defer program.Close()
			relays = append(relays, relay)
		}
		time.Sleep(time.Duration(i%10) * 100 * time.Microsecond)
		io.WriteString(own, "line\n")
		time.Sleep(time.Duration(i%7) * 100 * time.Microsecond)
		for _, relay := range relays {
			relay.end()
		}
		if line := readLine(t, file); line != "line" {
			t.Errorf("got %q", line)
		}
		own.Close()
		file.Close()
	}
}

// TestFasterReader checks that a relay goes on if another process gets the input that the relay has waited for.
func TestFasterReader(t *testing.T) {
	own, file := newConnection(t, "tcp", "127.0.0.1:0")
	relay, program, err := newInputRelay(file)
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	defer relay.end()
	last := make(chan struct{})
	go func() {
		for part := make([]byte, 1); part[0] != '!'; {
			if _, err := program.Read(part); err != nil {
				return
			}
		}
		close(last)
	}()
	for i := range 20_000 {
		io.WriteString(own, ".")
		delay := time.Duration(i%200) * 100 * time.Nanosecond // The relay only takes some microseconds.
		for start := time.Now(); time.Since(start) < delay; {
		}
		unix.Recvfrom(int(file.Fd()), make([]byte, 1), unix.MSG_DONTWAIT)
	}
	for start := time.Now(); time.Since(start) < 10*time.Second; {
		io.WriteString(own, "!") // The first one can get lost if the relay removes it instead of what the other process has read.
		select {
		case <-last:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Error("the program does not get its input any more")
}

// TestInterruptedStart checks that nothing keeps the files of a program open if its client ends before the program has started.
func TestInterruptedStart(t *testing.T) {
	forEachServer(t, func(t *testing.T, n *Namespace) {
		start := func(file *os.File) {
			t.Helper()
			client, server, err := ipc.Pair()
			if err != nil {
				t.Fatal(err)
			}
			if err := n.control.Send(controlRequest{}, server); err != nil {
				t.Fatal(err)
			}
			server.Close()
			request := programRequest{Args: ipc.Convert[ipc.Bytes]([]string{"sleep", "1210"}), Env: ipc.Convert[ipc.Bytes](os.Environ())}
			if err := client.Send(request, file, file, file); err != nil {
				t.Fatal(err)
			}
			client.Close()
			file.Close()
		}
		own, file := newConnection(t, "tcp", "127.0.0.1:0")
		start(file)
		own.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadAll(own); err != nil {
			t.Error(err)
		}

		// The lock ends when no process has the file any more.
		path := filepath.Join(t.TempDir(), "file")
		file = openFile(t, path, os.O_CREATE|os.O_RDWR)
		if err := unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		start(file)
		other := openFile(t, path, os.O_RDONLY)
		for deadline := time.Now().Add(10 * time.Second); unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("something still has the file open")
			}
		}
	})
}

// TestUnreadOutput checks that it is possible to end a program although nobody reads its output.
func TestUnreadOutput(t *testing.T) { forEachServer(t, testUnreadOutput) }

func testUnreadOutput(t *testing.T, n *Namespace) {
	type reader interface {
		io.Reader
		syscall.Conn
	}
	for name, create := range map[string]func(t *testing.T) (reader, *os.File){
		"pipe": func(t *testing.T) (reader, *os.File) { return newPipe(t) },
		"connection": func(t *testing.T) (reader, *os.File) {
			own, file := newConnection(t, "unix", filepath.Join(t.TempDir(), "socket"))
			return own.(*net.UnixConn), file
		},
	} {
		t.Run(name, func(t *testing.T) {
			own, file := create(t)
			process, err := n.Start(t.Context(), Program{Args: []string{"yes"}, Env: os.Environ(), Stdout: file})
			if err != nil {
				t.Fatal(err)
			}
			defer process.Close()
			file.Close()
			waitForBacklog(t, own)
			if err := process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			select {
			case <-process.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("it does not end")
			}
			if status, err := process.Wait(); err != nil || status != syscall.WaitStatus(unix.SIGTERM) {
				t.Errorf("got the status %x (%v)", status, err)
			}
			// What the program has written before its end is not lost.
			output, err := io.ReadAll(own)
			if err != nil || len(output) == 0 || strings.Trim(string(output), "y\n") != "" {
				t.Errorf("got %d bytes of output (%v), or the content is different", len(output), err)
			}
		})
	}
}

// TestInterruptedOutput checks that the output is complete after Ctrl+C on gVisor, even if the user reads it slowly, for example
// with "less".
func TestInterruptedOutput(t *testing.T) {
	n := startServer(t, "guest")
	own, file := newPipe(t)
	messages, stderr := newPipe(t)
	// The pipe has 64 KiB, so not everything fits into it. The program can write the rest nevertheless.
	script := "trap 'echo end; exit 3' INT; head -c 100000 /dev/zero | tr '\\0' x; echo ready >&2; while true; do sleep 0.05; done"
	process, err := n.Start(t.Context(), Program{Args: []string{"sh", "-c", script}, Env: os.Environ(), Stdout: file, Stderr: stderr})
	if err != nil {
		t.Fatal(err)
	}
	defer process.Close()
	file.Close()
	readLine(t, messages)
	if err := process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case <-process.Done():
		t.Error("got the exit status before the output")
	case <-time.After(outputGrace + 500*time.Millisecond):
	}
	if output, err := io.ReadAll(own); err != nil || string(output) != strings.Repeat("x", 100000)+"end\n" {
		t.Errorf("got %d bytes of output (%v), or the content is different", len(output), err)
	}
	if status, err := process.Wait(); err != nil || status.ExitStatus() != 3 {
		t.Errorf("got the status %x (%v)", status, err)
	}
}

// waitForBacklog waits until nothing more fits into a pipe or connection that nobody reads.
func waitForBacklog(t *testing.T, own syscall.Conn) {
	t.Helper()
	conn, err := own.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	for last, deadline := 0, time.Now().Add(20*time.Second); ; time.Sleep(200 * time.Millisecond) {
		unread := 0
		if controlErr := conn.Control(func(fd uintptr) { unread, err = unix.IoctlGetInt(int(fd), unix.TIOCINQ) }); controlErr != nil || err != nil {
			t.Fatal(controlErr, err)
		}
		if unread > 0 && unread == last {
			return
		}
		if last = unread; time.Now().After(deadline) {
			t.Fatalf("the program has not written enough, but only %d bytes", unread)
		}
	}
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
