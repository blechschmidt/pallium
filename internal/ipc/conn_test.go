package ipc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type message struct {
	Text  string
	Bytes []Bytes
}

// connections returns both ends of a connection.
func connections(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	a, file, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := FromFile(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// countFiles returns the number of open files of this process.
func countFiles(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestMessages(t *testing.T) {
	a, b := connections(t)
	sent := []message{
		{Text: "first"},
		{},
		{Bytes: []Bytes{"", "a\xffb\x00", "ä"}},
		{Text: strings.Repeat("long", 1<<20)}, // more than fits into the buffer of the socket
		{Text: "last"},
	}
	go func() {
		for _, m := range sent {
			if err := a.Send(m); err != nil {
				t.Error(err)
			}
		}
		a.Close()
	}()
	for i, want := range sent {
		var got message
		files, err := b.Receive(&got, 0)
		if err != nil || len(files) != 0 {
			t.Fatalf("message %d: got %d files and the error %v", i, len(files), err)
		}
		if got.Text != want.Text || len(got.Bytes) != len(want.Bytes) {
			t.Errorf("message %d: got %.100v, want %.100v", i, got, want)
		}
		for j := range want.Bytes {
			if got.Bytes[j] != want.Bytes[j] {
				t.Errorf("message %d: got %q, want %q", i, got.Bytes[j], want.Bytes[j])
			}
		}
	}
	if _, err := b.Receive(new(message), 0); err != io.EOF {
		t.Errorf("got the error %v after the end, want EOF", err)
	}
}

func TestFiles(t *testing.T) {
	a, b := connections(t)
	before := countFiles(t)
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// Files must arrive with their own message, even if several messages are waiting.
	for _, step := range []struct {
		text  string
		files []*os.File
	}{{"none", nil}, {"both", []*os.File{read, write}}, {strings.Repeat("large", 10000), []*os.File{write}}, {"none again", nil}} {
		if err := a.Send(message{Text: step.text}, step.files...); err != nil {
			t.Fatal(err)
		}
	}
	read.Close()
	write.Close()
	var got message
	var received []*os.File
	for i, want := range []int{0, 2, 1, 0} {
		files, err := b.Receive(&got, 2)
		if err != nil || len(files) != want {
			t.Fatalf("message %d (%.10s): got %d files and the error %v, want %d files", i, got.Text, len(files), err, want)
		}
		received = append(received, files...)
	}
	for _, file := range received {
		if flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("a received file is not closed when a program is started: flags %x, %v", flags, err)
		}
	}
	if _, err := received[2].WriteString("content"); err != nil {
		t.Error(err)
	}
	received[1].Close()
	received[2].Close()
	if content, err := io.ReadAll(received[0]); err != nil || string(content) != "content" {
		t.Errorf("got (%q, %v) through the received files", content, err)
	}
	received[0].Close()
	if after := countFiles(t); after != before {
		t.Errorf("%d files are open, but only %d before the test", after, before)
	}
}

func TestInvalidMessages(t *testing.T) {
	header := func(size int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(size)) }
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	three := unix.UnixRights(int(read.Fd()), int(read.Fd()), int(read.Fd()))
	for _, test := range []struct {
		name     string
		data     []byte
		rights   []byte
		maxFiles int
		want     string
	}{
		{name: "incomplete header", data: header(2)[:3], want: "unexpected EOF"},
		{name: "no content", data: header(2), want: "unexpected EOF"},
		{name: "incomplete content", data: append(header(20), "{}"...), want: "unexpected EOF"},
		{name: "too long", data: header(maxMessage + 1), want: "it is too long: 16777217 bytes"},
		{name: "no JSON", data: append(header(2), "xy"...), want: "invalid character 'x' looking for beginning of value"},
		{name: "unexpected files", data: append(header(2), "{}"...), rights: three, want: "it has too many files"},
		{name: "too many files", data: append(header(2), "{}"...), rights: three, maxFiles: 1, want: "it has too many files"},
		{name: "files before an error", data: header(2)[:3], rights: three, maxFiles: 3, want: "unexpected EOF"},
	} {
		a, b := connections(t)
		before := countFiles(t)
		if _, _, err := a.socket.WriteMsgUnix(test.data, test.rights, nil); err != nil {
			t.Fatal(err)
		}
		if err := a.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		files, err := b.Receive(new(message), test.maxFiles)
		want := "cannot receive a message from another process of pallium: " + test.want
		if err == nil || err.Error() != want || files != nil {
			t.Errorf("%s: got the error %v, want %q", test.name, err, want)
		}
		if after := countFiles(t); after != before {
			t.Errorf("%s: %d received files were not closed", test.name, after-before)
		}
	}
	a, _ := connections(t)
	if err := a.Send(message{Text: strings.Repeat("x", maxMessage)}); !errors.Is(err, unix.EMSGSIZE) {
		t.Errorf("got the error %v for a message that is too long", err)
	}
}

// TestPeerEnd checks what a process notices if the other one ends without reading its messages.
func TestPeerEnd(t *testing.T) {
	a, b := connections(t)
	if err := a.Send(message{Text: "unread"}); err != nil {
		t.Fatal(err)
	}
	if err := b.Send(message{Text: "answer"}); err != nil {
		t.Fatal(err)
	}
	b.Close()
	var got message
	if _, err := a.Receive(&got, 0); err != nil || got.Text != "answer" {
		t.Errorf("got (%q, %v), want the message from before the end", got.Text, err)
	}
	if _, err := a.Receive(&got, 0); err != io.EOF {
		t.Errorf("got the error %v, want EOF", err)
	}
	if err := a.Send(message{}); !errors.Is(err, unix.EPIPE) {
		t.Errorf("got the error %v when sending, want EPIPE", err)
	}
}

func TestCloseWrite(t *testing.T) {
	a, b := connections(t)
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Receive(new(message), 0); err != io.EOF {
		t.Errorf("got the error %v, want EOF", err)
	}
	if err := b.Send(message{Text: "answer"}); err != nil {
		t.Error(err)
	}
	var got message
	if _, err := a.Receive(&got, 0); err != nil || got.Text != "answer" {
		t.Errorf("got (%q, %v), want the answer", got.Text, err)
	}
}

func TestReceiveDeadline(t *testing.T) {
	a, _ := connections(t)
	if err := a.SetReceiveDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Receive(new(message), 0); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("got the error %v, want %v", err, os.ErrDeadlineExceeded)
	}
}

// TestConcurrentMessages checks that messages of several goroutines are not mixed.
// TestSendTimeout checks that a process that does not read cannot block another one.
func TestSendTimeout(t *testing.T) {
	previous := sendTimeout
	defer func() { sendTimeout = previous }()
	sendTimeout = 50 * time.Millisecond
	a, b := connections(t)
	if err := a.Send(message{Text: strings.Repeat("long", 1<<20)}); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("got the error %v, want %v", err, os.ErrDeadlineExceeded)
	}
	b.SetReceiveDeadline(time.Now().Add(10 * time.Second))
	// The rest of the message must not be mistaken for others.
	if err := a.Send(message{Text: "next"}); !errors.Is(err, syscall.EPIPE) {
		t.Errorf("got the error %v after an incomplete message, want %v", err, syscall.EPIPE)
	}
	if _, err := b.Receive(new(message), 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("got the error %v at the other end, want %v", err, io.ErrUnexpectedEOF)
	}
}

func TestConcurrentMessages(t *testing.T) {
	a, b := connections(t)
	const senders, count = 8, 50
	var group sync.WaitGroup
	for i := range senders {
		group.Go(func() {
			for range count {
				if err := a.Send(message{Text: strings.Repeat(string(rune('a'+i)), 50000)}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	for range senders * count {
		var got message
		if _, err := b.Receive(&got, 0); err != nil {
			t.Fatal(err)
		}
		if got.Text != strings.Repeat(got.Text[:1], 50000) {
			t.Fatal("two messages are mixed")
		}
	}
	group.Wait()
}

// TestPassConnection passes a connection on to a third process, as the supervisor does.
func TestPassConnection(t *testing.T) {
	client, accepted := connections(t)
	supervisor, server := connections(t)
	file, err := accepted.File()
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Send(message{Text: "connection"}, file); err != nil {
		t.Fatal(err)
	}
	file.Close()
	accepted.Close()
	files, err := server.Receive(new(message), 1)
	if err != nil {
		t.Fatal(err)
	}
	passed, err := FromFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Send(message{Text: "request"}); err != nil {
		t.Fatal(err)
	}
	var got message
	if _, err := passed.Receive(&got, 0); err != nil || got.Text != "request" {
		t.Errorf("got (%q, %v), want the request", got.Text, err)
	}
	passed.Close()
	if _, err := client.Receive(&got, 0); err != io.EOF {
		t.Errorf("got the error %v, want EOF: a file of the connection was not closed", err)
	}
}

func TestPeer(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: filepath.Join(t.TempDir(), "socket")})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	socket, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	peer, err := NewConn(socket).Peer()
	if err != nil {
		t.Fatal(err)
	}
	if want := (unix.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}); *peer != want {
		t.Errorf("got %+v, want %+v", *peer, want)
	}
}

func TestFromFile(t *testing.T) {
	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := FromFile(file); err == nil || conn != nil {
		t.Errorf("got (%v, %v) for a file that is not a socket", conn, err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := FromFile(os.NewFile(uintptr(fd), "socket")); err == nil || conn != nil {
		t.Errorf("got (%v, %v) for a TCP socket", conn, err)
	}
}

func TestBytes(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	text, err := Bytes(all).MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	var got Bytes
	if err := got.UnmarshalText(text); err != nil || !bytes.Equal([]byte(got), all) {
		t.Errorf("got (%q, %v), want %q", got, err, all)
	}
	if err := got.UnmarshalText([]byte("no base64")); err == nil {
		t.Error("an invalid text was accepted")
	}
	if Convert[Bytes]([]string(nil)) != nil {
		t.Error("nil was not preserved")
	}
}

func TestError(t *testing.T) {
	if err := NewError(nil).Err(); err != nil {
		t.Errorf("got the error %v, want none", err)
	}
	_, original := os.Open("/nonexistent")
	a, b := connections(t)
	if err := a.Send(NewError(original)); err != nil {
		t.Fatal(err)
	}
	received := new(Error)
	if _, err := b.Receive(received, 0); err != nil {
		t.Fatal(err)
	}
	if err := received.Err(); err.Error() != original.Error() || !errors.Is(err, os.ErrNotExist) || !errors.Is(err, syscall.ENOENT) {
		t.Errorf("got %#v, want an error like %q", err, original)
	}
	if err := NewError(errors.New("text")).Err(); errors.Unwrap(err) != nil || err.Error() != "text" {
		t.Errorf("got %#v for an error without a number", err)
	}
}
