package network

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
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
	expect := func(t *testing.T, program *sysutil.Program, complete bool, atLeast time.Duration) {
		t.Helper()
		begin := time.Now()
		if got := AwaitIdle(t.Context(), Relay{Current, program.PID()}); got != complete {
			t.Errorf("got %v after %v", got, time.Since(begin))
		}
		if waited := time.Since(begin); waited < atLeast {
			t.Errorf("The function has only waited for %v instead of %v.", waited, atLeast)
		}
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
		if AwaitIdle(ctx, Relay{Current, program.PID()}) {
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
	t.Run("ended program", func(t *testing.T) {
		program := startRelay(t, "exit 0")
		program.Wait()
		expect(t, program, true, 0)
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
				return AwaitIdle(ctx, Relay{Current, program.PID()})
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
