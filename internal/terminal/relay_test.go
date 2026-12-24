package terminal

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// attached is a relay between two pseudoterminals. The test plays the role of the user at the first one.
type attached struct {
	*Relay
	user     *os.File // the controller of the user's terminal
	terminal *os.File // the terminal of the program
}

func attach(t *testing.T) attached {
	t.Helper()
	user, userTerminal := open(t, Size{Rows: 24, Columns: 80})
	controller, terminal := open(t, Size{})
	relay, err := Attach(userTerminal, userTerminal, controller)
	if err != nil {
		t.Fatal(err)
	}
	return attached{relay, user, terminal}
}

func waitForSize(t *testing.T, file *os.File, want Size) {
	t.Helper()
	var got Size
	for range 500 {
		var err error
		if got, err = GetSize(file); err != nil {
			t.Fatal(err)
		}
		if got == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("got the size %v, want %v", got, want)
}

func TestRelay(t *testing.T) {
	a := attach(t)
	write(t, a.terminal, "output\n")
	read(t, a.user, "output\r\n")
	write(t, a.user, "input")
	read(t, a.user, "input") // the echo of the program's terminal
	write(t, a.user, "\x03") // Ctrl+C has no effect in the terminal of the user.
	read(t, a.user, "^C")
	if err := a.End(); err != nil {
		t.Error(err)
	}
	// The input after the end is for the next program that uses the terminal.
	write(t, a.user, "next\r")
	read(t, a.user, "next\r\n")
	buffer := make([]byte, 100)
	if n, err := a.input.Read(buffer); err != nil || string(buffer[:n]) != "next\n" {
		t.Errorf("got the input %q (%v) after the end, want \"next\\n\"", buffer[:n], err)
	}
}

func TestRelaySize(t *testing.T) {
	a := attach(t)
	defer a.End()
	waitForSize(t, a.terminal, Size{Rows: 24, Columns: 80})
	size := Size{Rows: 50, Columns: 132, Width: 1000, Height: 700}
	if err := SetSize(a.user, size); err != nil {
		t.Fatal(err)
	}
	// The kernel sends this signal only to the process group in the foreground of the terminal.
	if err := unix.Kill(os.Getpid(), unix.SIGWINCH); err != nil {
		t.Fatal(err)
	}
	waitForSize(t, a.terminal, size)
}

// TestRelayFinalOutput checks that the output of a program arrives completely, although it ends immediately and the
// terminal of the user is slow.
func TestRelayFinalOutput(t *testing.T) {
	a := attach(t)
	received := make(chan string)
	const lines = 3000
	go func() {
		var got strings.Builder
		buffer := make([]byte, 4000)
		for !strings.HasSuffix(got.String(), "end") {
			if err := a.user.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Error(err)
			}
			n, err := a.user.Read(buffer)
			got.Write(buffer[:n])
			if err != nil {
				t.Error(err)
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		received <- got.String()
	}()
	cmd := exec.Command("sh", "-c", `i=0; while [ $i -lt 3000 ]; do echo "line $i"; i=$((i+1)); done; printf end`)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = a.terminal, a.terminal, a.terminal
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	a.terminal.Close()
	if err := a.End(); err != nil {
		t.Error(err)
	}
	if got := <-received; strings.Count(got, "\r\n") != lines || !strings.HasPrefix(got, "line 0\r\nline 1\r\n") {
		t.Errorf("got %d lines, want %d", strings.Count(got, "\r\n"), lines)
	}
}

// TestRelayEnd checks that the relay ends although other processes still use the terminal.
func TestRelayEnd(t *testing.T) {
	for name, script := range map[string]string{
		"silent": `sleep 60`,
		"noisy":  `while true; do echo x; done`,
	} {
		t.Run(name, func(t *testing.T) {
			a := attach(t)
			cmd := exec.Command("sh", "-c", script)
			cmd.Stdout = a.terminal
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Wait()
			defer unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
			go func() {
				buffer := make([]byte, bufferSize)
				for {
					if _, err := a.user.Read(buffer); err != nil {
						return
					}
				}
			}()
			ended := make(chan error)
			go func() { ended <- a.End() }()
			select {
			case err := <-ended:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(20 * time.Second):
				t.Error("the relay does not end")
			}
		})
	}
}

// TestRelayReopen checks that output still arrives if a program closes the terminal and opens it again.
func TestRelayReopen(t *testing.T) {
	a := attach(t)
	defer a.End()
	path, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", a.terminal.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	a.terminal.Close()
	time.Sleep(2 * reopenDelay)
	again, err := os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("cannot open the terminal by its name: %v", err)
	}
	defer again.Close()
	write(t, again, "again")
	read(t, a.user, "again")
}

// TestRelayHangup checks that the relay does not hang if the terminal of the user is closed.
func TestRelayHangup(t *testing.T) {
	a := attach(t)
	a.user.Close()
	write(t, a.terminal, strings.Repeat("output", 20000)) // more than the kernel stores, so somebody has to read it
	a.End()                                               // The error depends on the time.
}

func TestAttachError(t *testing.T) {
	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if relay, err := Attach(file, file, file); err == nil || relay != nil {
		t.Errorf("got (%v, %v) without a terminal", relay, err)
	}
}
