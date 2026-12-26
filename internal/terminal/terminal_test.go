package terminal

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// open creates a pseudoterminal for a test.
func open(t *testing.T, size Size) (controller, terminal *os.File) {
	t.Helper()
	controller, terminal, err := Open(size)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		t.Skipf("this system does not allow terminals: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { controller.Close(); terminal.Close() })
	return controller, terminal
}

// read waits until the file contains the text.
func read(t *testing.T, file *os.File, want string) {
	t.Helper()
	if err := file.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	buffer := make([]byte, 1000)
	for !strings.Contains(got.String(), want) {
		n, err := file.Read(buffer)
		got.Write(buffer[:n])
		if err != nil {
			t.Fatalf("got %q and the error %v, want %q", got.String(), err, want)
		}
	}
	if got.String() != want {
		t.Errorf("got %q, want %q", got.String(), want)
	}
}

func write(t *testing.T, file *os.File, text string) {
	t.Helper()
	if _, err := file.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func TestOpen(t *testing.T) {
	size := Size{Rows: 30, Columns: 100, Width: 800, Height: 600}
	controller, terminal := open(t, size)
	for _, file := range []*os.File{controller, terminal} {
		if !IsTerminal(file) {
			t.Errorf("%s is not a terminal", file.Name())
		}
		if got, err := GetSize(file); err != nil || got != size {
			t.Errorf("%s has the size %v (%v), want %v", file.Name(), got, err, size)
		}
		if flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("%s is not closed when a program is started: flags %x, %v", file.Name(), flags, err)
		}
	}
	if flags, err := unix.FcntlInt(terminal.Fd(), unix.F_GETFL, 0); err != nil || flags&^unix.O_LARGEFILE != unix.O_RDWR {
		t.Errorf("the terminal has the flags %#x (%v), which gVisor does not expect", flags, err)
	}
	write(t, terminal, "output\n")
	read(t, controller, "output\r\n")
	write(t, controller, "input\r")
	buffer := make([]byte, 100)
	if n, err := terminal.Read(buffer); err != nil || string(buffer[:n]) != "input\n" {
		t.Errorf("got the input %q (%v)", buffer[:n], err)
	}
}

func TestIsTerminal(t *testing.T) {
	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if IsTerminal(file) {
		t.Error("/dev/null is considered a terminal")
	}
	if _, err := GetSize(file); !errors.Is(err, unix.ENOTTY) {
		t.Errorf("got the error %v for the size of /dev/null", err)
	}
	if err := SetSize(file, Size{}); !errors.Is(err, unix.ENOTTY) {
		t.Errorf("got the error %v when changing the size of /dev/null", err)
	}
	if _, err := MakeRaw(file); !errors.Is(err, unix.ENOTTY) {
		t.Errorf("got the error %v when changing the mode of /dev/null", err)
	}
}

func getMode(t *testing.T, terminal *os.File) unix.Termios {
	t.Helper()
	mode, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return *mode
}

func TestMakeRaw(t *testing.T) {
	controller, terminal := open(t, Size{})
	before := getMode(t, terminal)
	restore, err := MakeRaw(terminal)
	if err != nil {
		t.Fatal(err)
	}
	write(t, terminal, "a\nb") // would be changed to \r\n
	read(t, controller, "a\nb")
	const input = "\x03\x04\r\x11\x13\x1a\x1c" // the keys that have a special meaning
	write(t, controller, input)
	buffer := make([]byte, 100)
	if n, err := terminal.Read(buffer); err != nil || string(buffer[:n]) != input {
		t.Errorf("got the input %q (%v), want %q", buffer[:n], err, input)
	}
	if err := restore(); err != nil {
		t.Error(err)
	}
	if after := getMode(t, terminal); after != before {
		t.Errorf("got the mode %+v, want the previous one %+v", after, before)
	}
}

func TestKeepMode(t *testing.T) {
	controller, terminal := open(t, Size{})
	expectInput := func(want string) {
		t.Helper()
		buffer := make([]byte, 100)
		if n, err := terminal.Read(buffer); err != nil || string(buffer[:n]) != want {
			t.Errorf("got the input %q (%v), want %q", buffer[:n], err, want)
		}
	}
	// enter waits for the echo, because the text arrives at the terminal some time after the end of write.
	enter := func(text, echo string) {
		t.Helper()
		write(t, controller, text)
		read(t, controller, echo)
	}
	before := getMode(t, terminal)
	restore := KeepMode(terminal)
	enter("for the next program\r", "for the next program\r\n")
	if err := restore(); err != nil {
		t.Error(err)
	}
	expectInput("for the next program\n")

	if _, err := changeMode(terminal, unix.TCSETS, func(mode *unix.Termios) { mode.Lflag &^= unix.ICANON }); err != nil {
		t.Fatal(err)
	}
	enter("a part of a passw", "a part of a passw")
	if err := restore(); err != nil {
		t.Error(err)
	}
	if after := getMode(t, terminal); after != before {
		t.Errorf("got the mode %+v, want the previous one %+v", after, before)
	}
	enter("next line\r", "next line\r\n")
	expectInput("next line\n")

	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := KeepMode(file)(); err != nil {
		t.Errorf("got the error %v for a file that is not a terminal", err)
	}
}
