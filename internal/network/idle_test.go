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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// endlessPatience is for relays that finish their work. It is much more than they need, even if the machine is busy with
// other tests.
const endlessPatience = 30 * time.Second

// expectWaiting checks that a certain time has passed.
func expectWaiting(t *testing.T, since time.Time, atLeast time.Duration) {
	t.Helper()
	if waited := time.Since(since); waited < atLeast {
		t.Errorf("The function has only waited for %v instead of %v.", waited, atLeast)
	}
}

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

// relayOf returns a relay that consists of a shell script and the programs that it is running. If only the script counted, it
// would be idle whenever such a program does not get any processor time.
func relayOf(script *sysutil.Program) Relay {
	return Relay{Current, func() ([]int, error) {
		pids := []int{script.PID()}
		children, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%[1]d/children", script.PID())) // fails after the end
		for _, child := range strings.Fields(string(children)) {
			pid, err := strconv.Atoi(child)
			if err != nil {
				return nil, err
			}
			pids = append(pids, pid)
		}
		return pids, nil
	}}
}

func TestAwaitIdle(t *testing.T) {
	const patience = 500 * time.Millisecond
	expect := func(t *testing.T, relay Relay, memory Memory, want bool, atLeast time.Duration) {
		t.Helper()
		begin := time.Now()
		if got := AwaitIdle(t.Context(), relay, memory); got != want {
			t.Errorf("got %v after %v", got, time.Since(begin))
		}
		expectWaiting(t, begin, atLeast)
	}
	completes := func(t *testing.T, relay Relay, memory Memory) {
		t.Helper()
		usePatience(t, endlessPatience)
		expect(t, relay, memory, true, idleTime)
	}
	givesUp := func(t *testing.T, relay Relay, memory Memory) {
		t.Helper()
		usePatience(t, patience)
		expect(t, relay, memory, false, patience)
	}
	const wait = "read -r line < <(sleep 60)" // Bash itself has no work to do.

	t.Run("open connection", func(t *testing.T) {
		relay, _ := connect(t)
		completes(t, relayOf(startRelay(t, wait, relay)), Memory{})
	})
	t.Run("unread data", func(t *testing.T) {
		relay, other := connect(t)
		io.WriteString(other, "text")
		givesUp(t, relayOf(startRelay(t, wait, relay)), Memory{})
	})
	t.Run("late reader", func(t *testing.T) {
		begin := time.Now()
		relay, other := connect(t)
		io.WriteString(other, "text\n")
		completes(t, relayOf(startRelay(t, "read -t 0.3 < <(sleep 60); read -r line <&3; "+wait, relay)), Memory{})
		expectWaiting(t, begin, 300*time.Millisecond)
	})
	t.Run("busy program", func(t *testing.T) {
		relay, _ := connect(t)
		program := startRelay(t, "end=$((SECONDS + 10)); while [ $SECONDS -lt $end ]; do :; done", relay)
		ctx, cancel := context.WithTimeout(t.Context(), 3*idleTime)
		defer cancel()
		if AwaitIdle(ctx, relayOf(program), Memory{}) {
			t.Error("A program that is running is not idle.")
		}
	})
	t.Run("unconfirmed data", func(t *testing.T) {
		begin := time.Now()
		relay, other := connect(t)
		program := startRelay(t, "head -c 20000000 /dev/zero >&3; exec 3>&-; "+wait, relay)
		received := make(chan int64, 1)
		time.AfterFunc(200*time.Millisecond, func() {
			size, _ := io.Copy(io.Discard, other)
			received <- size
		})
		completes(t, relayOf(program), Memory{})
		expectWaiting(t, begin, 200*time.Millisecond)
		if got := <-received; got != 20000000 {
			t.Errorf("got %d bytes", got)
		}
	})
	t.Run("rare checks", func(t *testing.T) {
		// If the current process gets little processor time, it only sees now and then what the relay is doing. A single
		// moment without work does not mean that nothing is left to do.
		relay, other := connect(t)
		io.WriteString(other, "text")
		busy := startRelay(t, wait, relay).PID()
		var checks int
		var lastWork time.Time
		completes(t, Relay{Current, func() (pids []int, _ error) {
			if checks++; checks <= 5 {
				time.Sleep(2 * idleTime)
			}
			if checks <= 3 || checks == 5 {
				pids, lastWork = append(pids, busy), time.Now()
			}
			return pids, nil
		}}, Memory{})
		if checks < 5+minIdleChecks {
			t.Errorf("The relay was idle after %d checks.", checks)
		}
		expectWaiting(t, lastWork, idleTime)
	})
	t.Run("proxy", func(t *testing.T) {
		// The program closes the connection of its client only after a while.
		begin := time.Now()
		server, client := connect(t)
		port := server.LocalAddr().(*net.TCPAddr).AddrPort().Port()
		program := startRelay(t, "read -t 0.3 < <(exec 3>&-; sleep 60); exec 3>&-; "+wait, server)
		completes(t, relayOf(program), Memory{Port: port})
		expectWaiting(t, begin, 300*time.Millisecond)
		if n, err := client.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("got %d bytes (%v), although the program had to close the connection before", n, err)
		}
	})
	t.Run("open connection of a proxy", func(t *testing.T) {
		// This is not a sign of lost data, but the reason to wait for a while.
		server, _ := connect(t)
		port := server.LocalAddr().(*net.TCPAddr).AddrPort().Port()
		relay := relayOf(startRelay(t, wait, server))
		completes(t, relay, Memory{}) // From now on, the script does nothing any more.
		usePatience(t, patience)
		expect(t, relay, Memory{Port: port}, true, patience)
		expect(t, relay, Memory{Port: port, Patience: 2 * patience}, true, 2*patience)
	})
	t.Run("client of a proxy", func(t *testing.T) {
		conn, server := connect(t)
		other, _ := connect(t)
		memory := Memory{Server: server.LocalAddr().(*net.TCPAddr).AddrPort(), Reply: 5}
		relay := relayOf(startRelay(t, "read -r -N 3 <&3; read -r -N 2 <&3; "+wait, conn, other))
		givesUp(t, relay, memory)
		io.WriteString(server, "abc")
		givesUp(t, relay, memory)
		begin := time.Now()
		time.AfterFunc(300*time.Millisecond, func() { io.WriteString(server, "de") })
		completes(t, relay, memory)
		expectWaiting(t, begin, 300*time.Millisecond)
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
		givesUp(t, relay, Memory{})
		pids = pids[:2]
		completes(t, relay, Memory{})
	})
	t.Run("ended program", func(t *testing.T) {
		program := startRelay(t, "exit 0")
		program.Wait()
		completes(t, relayOf(program), Memory{})
	})
}

func TestSinceSending(t *testing.T) {
	const precision = 100 * time.Millisecond // of the kernel
	// expect lets one end of a connection send something, and checks the time afterwards.
	expect := func(t *testing.T, sender net.Conn) {
		t.Helper()
		begin := time.Now()
		if _, err := io.WriteString(sender, "text"); err != nil {
			t.Fatal(err)
		}
		end := time.Now()
		for range 2 {
			atLeast := time.Since(end) - precision
			got, err := own.sinceSending()
			if atMost := time.Since(begin) + precision; err != nil || got < atLeast || got > atMost {
				t.Errorf("got %v (%v), want %v to %v", got, err, atLeast, atMost)
			}
			time.Sleep(3 * precision)
		}
	}
	for name, address := range map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"} {
		t.Run(name, func(t *testing.T) {
			conn, server := connectWith(t, address, false, false)
			expect(t, conn)
			expect(t, server) // This end belongs to the same process.
			expect(t, conn)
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
		expect(t, server) // The listener does not count, although the kernel also returns a time for it.
	})
}

func TestAwaitSettling(t *testing.T) {
	const settling, tolerance = time.Second, 100 * time.Millisecond // The kernel measures the time less precisely.
	expectShort := func(t *testing.T, begin time.Time, limit time.Duration) {
		t.Helper()
		if waited := time.Since(begin); waited > limit {
			t.Errorf("The function has waited for %v, although this was not necessary.", waited)
		}
	}
	t.Run("connection", func(t *testing.T) {
		conn, _ := connect(t)
		begin := time.Now()
		io.WriteString(conn, "text")
		if err := AwaitSettling(own, settling); err != nil {
			t.Error(err)
		}
		expectWaiting(t, begin, settling-tolerance)
		time.Sleep(tolerance)
		begin = time.Now()
		if err := AwaitSettling(own, settling); err != nil {
			t.Error(err)
		}
		expectShort(t, begin, settling-tolerance)
	})
	want := errors.New("the reason")
	for name, relay := range map[string]Relay{
		"no processes": {Current, func() ([]int, error) { return nil, nil }}, "error": {Current, func() ([]int, error) { return nil, want }},
	} {
		t.Run(name, func(t *testing.T) {
			begin := time.Now()
			if err := AwaitSettling(relay, time.Minute); (err != nil) != (name == "error") || err != nil && err != want {
				t.Errorf("got the error %v", err)
			}
			expectShort(t, begin, time.Minute/2)
		})
	}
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
	const size = 20000000
	for name, test := range map[string]struct {
		read     bool // whether the other side receives anything before the program ends
		patience time.Duration
		wantErr  error
	}{"complete": {true, endlessPatience, nil}, "incomplete": {false, 300 * time.Millisecond, unix.ECONNRESET}} {
		t.Run(name, func(t *testing.T) {
			usePatience(t, test.patience)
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
			err := StopRelay(program, endlessPatience, endlessPatience, func(ctx context.Context) bool {
				return AwaitIdle(ctx, relayOf(program), Memory{})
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
