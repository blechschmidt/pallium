package network

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// startRelay starts a shell script that inherits the given connections as the files 3, 4 and so on.
func startRelay(t *testing.T, script string, conns ...*net.TCPConn) *sysutil.Program {
	t.Helper()
	cmd := exec.Command("bash", "-c", script)
	for _, conn := range conns {
		file, err := conn.File()
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		conn.Close() // The only one who has it now is the program.
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
	}
	program, err := sysutil.StartProgram(cmd, "relay", sysutil.Start, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { program.Stop(0) })
	return program
}

func TestAwaitIdle(t *testing.T) {
	const patience = 500 * time.Millisecond
	usePatience(t, patience)
	expectRelay := func(t *testing.T, relay Relay, memory Memory, complete bool, atLeast time.Duration) {
		t.Helper()
		begin := time.Now()
		if got := AwaitIdle(t.Context(), relay, memory); got != complete {
			t.Errorf("got %v after %v", got, time.Since(begin))
		}
		if waited := time.Since(begin); waited < atLeast {
			t.Errorf("The function has only waited for %v instead of %v.", waited, atLeast)
		}
	}
	expect := func(t *testing.T, program *sysutil.Program, complete bool, atLeast time.Duration) {
		t.Helper()
		expectRelay(t, RelayOf(Current, program.PID()), Memory{}, complete, atLeast)
	}
	const wait = "read -r line < <(sleep 60)" // Bash itself has no work to do.

	t.Run("open connection", func(t *testing.T) {
		relay, _ := connect(t)
		expect(t, startRelay(t, wait, relay), true, idleTime)
	})
	t.Run("unread data", func(t *testing.T) {
		relay, other := connect(t)
		io.WriteString(other, "text")
		expect(t, startRelay(t, wait, relay), false, patience)
	})
	t.Run("late reader", func(t *testing.T) {
		relay, other := connect(t)
		io.WriteString(other, "text\n")
		expect(t, startRelay(t, "read -t 0.3 < <(sleep 60); read -r line <&3; "+wait, relay), true, 300*time.Millisecond)
	})
	t.Run("busy program", func(t *testing.T) {
		relay, _ := connect(t)
		program := startRelay(t, "end=$((SECONDS + 1)); while [ $SECONDS -lt $end ]; do :; done; "+wait, relay)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if AwaitIdle(ctx, RelayOf(Current, program.PID()), Memory{}) {
			t.Error("A program that is running is not idle.")
		}
	})
	t.Run("unconfirmed data", func(t *testing.T) {
		relay, other := connect(t)
		program := startRelay(t, "head -c 20000000 /dev/zero >&3; exec 3>&-; "+wait, relay)
		received := make(chan int64, 1)
		time.AfterFunc(200*time.Millisecond, func() {
			size, _ := io.Copy(io.Discard, other)
			received <- size
		})
		expect(t, program, true, 200*time.Millisecond)
		if got := <-received; got != 20000000 {
			t.Errorf("got %d bytes", got)
		}
	})
	t.Run("proxy", func(t *testing.T) {
		// The program closes the connection of its client only after a while.
		server, client := connect(t)
		port := server.LocalAddr().(*net.TCPAddr).AddrPort().Port()
		program := startRelay(t, "read -t 0.3 < <(exec 3>&-; sleep 60); exec 3>&-; "+wait, server)
		expectRelay(t, RelayOf(Current, program.PID()), Memory{Port: port}, true, 300*time.Millisecond)
		if n, err := client.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("got %d bytes (%v), although the program had to close the connection before", n, err)
		}
	})
	t.Run("open connection of a proxy", func(t *testing.T) {
		// This is not a sign of lost data, but the reason to wait for a while.
		server, _ := connect(t)
		port := server.LocalAddr().(*net.TCPAddr).AddrPort().Port()
		relay := RelayOf(Current, startRelay(t, wait, server).PID())
		expectRelay(t, relay, Memory{Port: port}, true, patience)
		expectRelay(t, relay, Memory{Port: port, Patience: 2 * patience}, true, 2*patience)
	})
	t.Run("client of a proxy", func(t *testing.T) {
		conn, server := connect(t)
		other, _ := connect(t)
		memory := Memory{Server: server.LocalAddr().(*net.TCPAddr).AddrPort(), Reply: 5}
		relay := RelayOf(Current, startRelay(t, "read -r -N 3 <&3; read -r -N 2 <&3; "+wait, conn, other).PID())
		expectRelay(t, relay, memory, false, patience)
		io.WriteString(server, "abc")
		expectRelay(t, relay, memory, false, patience)
		time.AfterFunc(300*time.Millisecond, func() { io.WriteString(server, "de") })
		expectRelay(t, relay, memory, true, 300*time.Millisecond)
	})
	t.Run("proxy that does not accept a connection", func(t *testing.T) {
		address := connectTooOften(t)
		for server, want := range map[netip.AddrPort]uint64{address: 6, netip.AddrPortFrom(address.Addr(), address.Port()^1): 0} {
			if left, _, err := own.workload(Memory{Server: server, Reply: 5}); err != nil || left.missing != want {
				t.Errorf("%v: got %+v (%v), want %d missing bytes", server, left, err, want)
			}
		}
	})
	t.Run("several programs", func(t *testing.T) {
		first, _ := connect(t)
		second, other := connect(t)
		io.WriteString(other, "text")
		pids := []int{1 << 30, startRelay(t, wait, first).PID(), startRelay(t, wait, second).PID()}
		relay := Relay{Current, func() ([]int, error) { return pids, nil }}
		expectRelay(t, relay, Memory{}, false, patience)
		pids = pids[:2]
		expectRelay(t, relay, Memory{}, true, idleTime)
	})
	t.Run("ended program", func(t *testing.T) {
		program := startRelay(t, "exit 0")
		program.Wait()
		expect(t, program, true, 0)
	})
}

func TestAwaitSettling(t *testing.T) {
	const settling = 400 * time.Millisecond
	expect := func(t *testing.T, relay Relay, atLeast, atMost time.Duration) {
		t.Helper()
		begin := time.Now()
		if err := AwaitSettling(relay, settling); err != nil {
			t.Error(err)
		}
		if waited := time.Since(begin); waited < atLeast || waited > atMost {
			t.Errorf("waited for %v, want %v to %v", waited, atLeast, atMost)
		}
	}
	const tolerance = 100 * time.Millisecond // The kernel measures the time less precisely.
	for name, address := range map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"} {
		t.Run(name, func(t *testing.T) {
			conn, server := connectWith(t, address, false, false)
			io.WriteString(conn, "text")
			expect(t, own, settling-tolerance, settling+tolerance)
			expect(t, own, 0, tolerance)
			io.WriteString(conn, "text")
			time.Sleep(settling / 2)
			expect(t, own, settling/2-tolerance, settling/2+tolerance)
			io.WriteString(server, "text") // This belongs to the same process.
			expect(t, own, settling-tolerance, settling+tolerance)
		})
	}
	t.Run("IPv4 with a socket for IPv6", func(t *testing.T) {
		listener, err := net.ListenTCP("tcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		client, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", listener.Addr().(*net.TCPAddr).Port))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		io.WriteString(server, "text")
		expect(t, own, settling-tolerance, settling+tolerance)
	})
	t.Run("without connections", func(t *testing.T) {
		expect(t, Relay{Current, func() ([]int, error) { return nil, nil }}, 0, tolerance)
	})
	t.Run("error", func(t *testing.T) {
		want := errors.New("the reason")
		if err := AwaitSettling(Relay{Current, func() ([]int, error) { return nil, want }}, settling); err != want {
			t.Errorf("got the error %v, want %v", err, want)
		}
	})
}

func TestIsRunning(t *testing.T) {
	// The name of a program must not have an influence.
	directory := t.TempDir()
	path := directory + "/a) R b"
	if err := os.WriteFile(path, []byte("#!/bin/sh\nread line\nwhile :; do :; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	reaches := func(want bool) bool {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		return sysutil.WaitFor(ctx, time.Millisecond, func() bool { return isRunning(cmd.Process.Pid) == want })
	}
	if !reaches(false) {
		t.Error("The program is running, although it waits for its input.")
	}
	io.WriteString(input, "\n")
	if !reaches(true) {
		t.Error("The program is not running, although it is busy.")
	}
	if isRunning(1 << 30) {
		t.Error("A process that does not exist is running.")
	}
}

// TestStopRelay checks that the other side only gets the end of the stream if it has received everything.
func TestStopRelay(t *testing.T) {
	usePatience(t, 100*time.Millisecond)
	const size = 20000000
	for name, test := range map[string]struct {
		read    bool // whether the other side receives anything before the program ends
		wantErr error
	}{"complete": {true, nil}, "incomplete": {false, unix.ECONNRESET}} {
		t.Run(name, func(t *testing.T) {
			relay, other := connect(t)
			program := startRelay(t, fmt.Sprint("head -c ", size, " /dev/zero >&3; read -r line < <(sleep 60)"), relay)
			var received atomic.Int64
			receive := func() error {
				n, err := io.Copy(io.Discard, other)
				received.Store(n)
				return err
			}
			result := make(chan error, 1)
			if test.read {
				go func() { result <- receive() }()
			}
			err := StopRelay(program, 10*time.Second, time.Second, func(ctx context.Context) bool {
				return AwaitIdle(ctx, RelayOf(Current, program.PID()), Memory{})
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := program.Wait(); !strings.Contains(err.Error(), "terminated") {
				t.Errorf("got the error %v", err)
			}
			if !test.read {
				result <- receive()
			}
			if err := ResetOnExit(os.Getpid()); errors.Is(err, unix.EPERM) && !test.read {
				t.Skip(err) // Some containers do not permit it.
			}
			if err := <-result; !errors.Is(err, test.wantErr) || (received.Load() == size) != test.read {
				t.Errorf("The other side has got %d bytes and the error %v, want %v.", received.Load(), err, test.wantErr)
			}
			if err := StopRelay(program, time.Second, time.Second, nil); err != nil {
				t.Errorf("got the error %v for a program that has already ended", err)
			}
		})
	}
}
