package audio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/relay"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// testTimeout is much more than anything takes.
const testTimeout = 20 * time.Second

// daemon is a PulseAudio daemon that only knows the authentication.
type daemon struct {
	// cookie is necessary for the access. If it is nil, the identity of the user is sufficient.
	cookie []byte
	// answer is the answer to the authentication if it is not nil.
	answer []byte
	// serve gets the connection after the authentication. If it is nil, the connection ends.
	serve func(conn *net.UnixConn)

	mu       sync.Mutex
	identity []unix.Ucred // of everybody who has authenticated
	versions []uint32
}

// listen makes the daemon available at a new path.
func (d *daemon) listen(t *testing.T) (path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "native")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := listener.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if err := d.authenticate(conn); err != nil {
					t.Log("the daemon ends the connection:", err)
				} else if d.serve != nil {
					d.serve(conn)
				}
			}()
		}
	}()
	return path
}

func (d *daemon) authenticate(conn *net.UnixConn) error {
	frame, extra := make([]byte, headerSize+3*numberSize+numberSize+cookieSize), make([]byte, 1000)
	n, extraLength, _, _, err := conn.ReadMsgUnix(frame, extra)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return fmt.Errorf("the authentication has %d bytes", n)
	}
	messages, err := unix.ParseSocketControlMessage(extra[:extraLength])
	if err != nil || len(messages) != 1 {
		return fmt.Errorf("got %d control messages (%v)", len(messages), err)
	}
	identity, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil {
		return err
	}
	command, tag, values, err := parseCommand(frame[headerSize:])
	if err != nil || command != commandAuthentication {
		return fmt.Errorf("got the command %d (%v)", command, err)
	}
	version := binary.BigEndian.Uint32(values[1:])
	d.mu.Lock()
	d.identity, d.versions = append(d.identity, *identity), append(d.versions, version)
	d.mu.Unlock()
	answer := newCommand(encodeNumber(commandReply), encodeNumber(tag), encodeNumber(35))
	if d.answer != nil {
		answer = d.answer
	} else if d.cookie != nil && !bytes.Equal(values[2*numberSize:], d.cookie) {
		answer = newCommand(encodeNumber(commandError), encodeNumber(tag), encodeNumber(errorAccess))
	}
	_, err = conn.Write(answer)
	return err
}

// echo sends every frame back.
func echo(conn *net.UnixConn) { io.Copy(conn, conn) }

// setEnvironment replaces all variables that matter.
func setEnvironment(t *testing.T, env ...string) {
	t.Helper()
	for _, name := range []string{"PULSE_SERVER", "PULSE_COOKIE", "PULSE_RUNTIME_PATH", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(name, "")
	}
	t.Setenv("HOME", t.TempDir())
	for _, entry := range env {
		name, value, _ := bytes.Cut([]byte(entry), []byte("="))
		t.Setenv(string(name), string(value))
	}
}

var currentUser = sandbox.Account{UID: os.Getuid(), GID: os.Getgid()}

func TestFindServer(t *testing.T) {
	cookie := bytes.Repeat([]byte("c"), cookieSize)
	cookiePath := filepath.Join(t.TempDir(), "cookie")
	if err := os.WriteFile(cookiePath, cookie, 0o600); err != nil {
		t.Fatal(err)
	}
	open, closed, silent, other := new(daemon), &daemon{cookie: cookie}, &daemon{answer: []byte{}}, &daemon{answer: []byte("HTTP/1.1 400 Bad Request")}
	old := &daemon{answer: newCommand(encodeNumber(commandError), encodeNumber(0), encodeNumber(17))}
	strange := &daemon{answer: newCommand(encodeNumber(99), encodeNumber(0))}
	early := &daemon{answer: soundFrame(8)}
	paths := make(map[*daemon]string)
	for _, d := range []*daemon{open, closed, silent, other, old, strange, early} {
		if d == silent {
			d.serve = func(conn *net.UnixConn) { io.Copy(io.Discard, conn) }
		}
		paths[d] = d.listen(t)
	}
	refusing := filepath.Join(t.TempDir(), "native")
	listener, err := net.Listen("unix", refusing)
	if err != nil {
		t.Fatal(err)
	}
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	listener.Close()

	previous := checkTimeout
	defer func() { checkTimeout = previous }()
	at := func(path string) string { return "cannot use the PulseAudio daemon at " + path + ": " }
	for name, test := range map[string]struct {
		servers string
		cookie  string
		want    string // the path
		err     string
	}{
		"accepts the user":   {servers: paths[open], want: paths[open]},
		"accepts the cookie": {servers: paths[closed], cookie: cookiePath, want: paths[closed]},
		"second":             {servers: "/missing " + refusing + " " + paths[closed] + " " + paths[open], want: paths[open]},
		"refuses the user":   {servers: paths[closed], err: at(paths[closed]) + "it refuses access"},
		"missing": {
			servers: "/missing /other/missing",
			err:     "the PulseAudio daemon of the user is not running, because there is no socket at /missing or /other/missing. Start it, or set the environment variable PULSE_SERVER to its address",
		},
		"not running":      {servers: refusing + " /missing", err: at(refusing) + "connect: connection refused"},
		"does not answer":  {servers: paths[silent], err: at(paths[silent]) + "it has not answered within 100ms"},
		"another protocol": {servers: paths[other], err: at(paths[other]) + "a frame has 1213486160 bytes"},
		"no command":       {servers: paths[early], err: at(paths[early]) + "it does not use the protocol of PulseAudio"},
		"another error":    {servers: paths[old], err: at(paths[old]) + "it reports the error 17"},
		"another answer":   {servers: paths[strange], err: at(paths[strange]) + "it answers with the command 99"},
	} {
		t.Run(name, func(t *testing.T) {
			if checkTimeout = testTimeout; name == "does not answer" {
				checkTimeout = 100 * time.Millisecond
			}
			setEnvironment(t, "PULSE_SERVER="+test.servers, "PULSE_COOKIE="+test.cookie)
			s, err := findServer(t.Context(), currentUser)
			if got := fmt.Sprint(err); err != nil && got != test.err || err == nil && (test.err != "" || s.address.address != test.want) {
				t.Errorf("got the daemon %q and the error %q, want %q and %q", s.address.address, got, test.want, test.err)
			}
		})
	}
	open.mu.Lock()
	defer open.mu.Unlock()
	for _, identity := range open.identity {
		if int(identity.Uid) != os.Getuid() || int(identity.Gid) != os.Getgid() || int(identity.Pid) != os.Getpid() {
			t.Errorf("the daemon has got the identity %+v", identity)
		}
	}
}

// startProxy starts a proxy, and returns the path of its socket.
func startProxy(t *testing.T, s server) (path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "proxy")
	listener, err := listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := new(sysutil.Cleanup)
	relay.Serve(listener, func(ctx context.Context) { s.serve(ctx, listener) }, cleanup)
	t.Cleanup(func() {
		ended := make(chan error, 1)
		go func() { ended <- cleanup.Run() }()
		select {
		case err := <-ended:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(testTimeout):
			t.Error("the proxy does not end")
		}
	})
	return path
}

// connectTo returns a connection of a program to a proxy for a daemon.
func connectTo(t *testing.T, d *daemon, s server) *net.UnixConn {
	t.Helper()
	s.address = address{"unix", d.listen(t)}
	return dial(t, startProxy(t, s))
}

func dial(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(testTimeout))
	return conn
}

func write(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Fatal(err)
	}
}

// expect reads what a frame should be.
func expect(t *testing.T, conn net.Conn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if n, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes: %.60q (%v), want %d bytes: %.60q", n, got[:n], err, len(want), want)
	}
}

func authentication(tag, version uint32, cookie []byte) []byte {
	return newCommand(encodeNumber(commandAuthentication), encodeNumber(tag), encodeNumber(version), encodeBytes(cookie))
}

// logIn authenticates a program, and returns the version that the daemon has got.
func logIn(t *testing.T, conn net.Conn, d *daemon, version uint32, cookie []byte) uint32 {
	t.Helper()
	write(t, conn, authentication(5, version, cookie))
	expect(t, conn, newCommand(encodeNumber(commandReply), encodeNumber(5), encodeNumber(35)))
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.versions[len(d.versions)-1]
}

// soundFrame returns a frame with random data for a stream.
func soundFrame(size int) []byte {
	frame := binary.BigEndian.AppendUint32(nil, uint32(size))
	frame = binary.BigEndian.AppendUint32(frame, 3)
	frame = binary.BigEndian.AppendUint64(frame, 1<<40)
	frame = binary.BigEndian.AppendUint32(frame, 1)
	for range size {
		frame = append(frame, byte(rand.Uint32()))
	}
	return frame
}

func TestProxyAuthentication(t *testing.T) {
	cookie, foreign := bytes.Repeat([]byte("c"), cookieSize), bytes.Repeat([]byte("f"), cookieSize)
	t.Run("identity", func(t *testing.T) {
		d := &daemon{serve: echo}
		conn := connectTo(t, d, server{owner: currentUser})
		// The daemon must not think that the program can share memory.
		if got := logIn(t, conn, d, 0xc0000023, foreign); got != 0x23 {
			t.Errorf("the daemon has got the version %#x", got)
		}
		if got := d.identity[0]; int(got.Uid) != os.Getuid() {
			t.Errorf("the daemon has got the identity %+v", got)
		}
	})
	t.Run("cookie of the user", func(t *testing.T) {
		d := &daemon{cookie: cookie}
		logIn(t, connectTo(t, d, server{owner: currentUser, cookie: cookie}), d, 35, foreign)
	})
	t.Run("cookie of the program", func(t *testing.T) {
		d := &daemon{cookie: cookie}
		logIn(t, connectTo(t, d, server{owner: currentUser}), d, 35, cookie)
	})
}

func TestProxyFrames(t *testing.T) {
	d := &daemon{serve: echo}
	conn := connectTo(t, d, server{owner: currentUser})
	logIn(t, conn, d, 35, make([]byte, cookieSize))
	proplist := bytes.Repeat([]byte("icon"), 100<<10)
	frames := [][]byte{newCommand(encodeNumber(20), encodeNumber(6)), newCommand(encodeNumber(82), encodeNumber(7), encodeBytes(proplist))}
	for _, size := range []int{0, 1, 1000, 128<<10 - headerSize - 1, 128<<10 - headerSize, 128<<10 - headerSize + 1, 128 << 10, 1<<20 + 7} {
		frames = append(frames, soundFrame(size))
	}
	go func() {
		for _, frame := range frames {
			conn.Write(frame)
		}
	}()
	for _, frame := range frames {
		expect(t, conn, frame)
	}

	// Nothing else than the data arrives, but it does arrive.
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	frame := newCommand(encodeNumber(20), encodeNumber(8))
	if _, _, err := conn.WriteMsgUnix(frame, unix.UnixRights(int(null.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	expect(t, conn, frame)
}

func TestProxyCommands(t *testing.T) {
	permitted := func(command uint32) bool {
		switch {
		case command < 3, command == 7: // answers, ending the daemon
			return false
		case 48 <= command && command <= 56: // disconnecting others, modules, obsolete
			return false
		case 61 <= command && command <= 66, 76 <= command && command <= 79, 91 <= command && command <= 95, command == 86: // only sent by the daemon
			return false
		case command == 87, command > 100: // extensions, shared memory, messages to modules, unknown
			return false
		}
		return true
	}
	d := &daemon{serve: echo}
	conn := connectTo(t, d, server{owner: currentUser})
	logIn(t, conn, d, 35, make([]byte, cookieSize))
	// The daemon sends sound at the same time. The answers of the proxy must not be in the middle of it.
	sound, end := soundFrame(200<<10), newCommand(encodeNumber(20), encodeNumber(99999))
	want := make(map[string]int)
	var requests [][]byte
	for command := range uint32(130) {
		if command == commandAuthentication {
			continue
		}
		request := newCommand(encodeNumber(command), encodeNumber(1000+command), encodeBytes([]byte("argument")))
		requests = append(requests, request, sound)
		want[string(sound)]++
		if permitted(command) {
			want[string(request)]++
		} else {
			want[string(newCommand(encodeNumber(commandError), encodeNumber(1000+command), encodeNumber(errorAccess)))]++
		}
	}
	go func() {
		for _, request := range append(requests, end) {
			conn.Write(request)
		}
	}()
	for {
		h, err := readHeader(conn)
		if err != nil {
			t.Fatal(err)
		}
		content := make([]byte, h.length())
		if _, err := io.ReadFull(conn, content); err != nil {
			t.Fatal(err)
		}
		frame := string(append(h[:], content...))
		if frame == string(end) {
			break
		}
		if want[frame]--; want[frame] < 0 {
			t.Fatalf("got an unexpected frame: %.80q", frame)
		}
	}
	for frame, count := range want {
		if count > 0 {
			t.Errorf("%d times, this is missing: %.80q", count, frame)
		}
	}
}

func TestProxyViolations(t *testing.T) {
	flagged := soundFrame(8)
	flagged[headerSize-4] = 0x80 // shared memory
	large := soundFrame(0)
	binary.BigEndian.PutUint32(large, maxFrame+1)
	longCommand := newCommand(encodeNumber(20), encodeNumber(1))
	binary.BigEndian.PutUint32(longCommand, maxCommand+1)
	incomplete := authentication(1, 35, make([]byte, cookieSize))
	login := [][]byte{encodeNumber(commandAuthentication), encodeNumber(1), encodeNumber(35)}
	otherLength := encodeBytes(make([]byte, cookieSize))
	otherLength[numberSize-1]++
	for name, data := range map[string][]byte{
		"shared memory":             flagged,
		"length of a frame":         large,
		"length of a command":       longCommand,
		"command without a tag":     newCommand(encodeNumber(20)),
		"command with another type": newCommand([]byte("s\x00\x00\x00\x14"), encodeNumber(1)),
		"empty command":             newCommand(),
		"unknown type of a value":   newCommand(encodeNumber(20), encodeNumber(1), []byte("?")),
		"short cookie":              authentication(1, 35, make([]byte, cookieSize-1)),
		"long cookie":               authentication(1, 35, make([]byte, cookieSize+1)),
		"data after the cookie":     newCommand(append(login, encodeBytes(make([]byte, cookieSize)), []byte("N"))...),
		"wrong length of a cookie":  newCommand(append(login, otherLength)...),
		"no version":                newCommand(encodeNumber(commandAuthentication), encodeNumber(1), encodeBytes(make([]byte, cookieSize))),
		"another protocol":          []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"),
		"incomplete command":        incomplete[:len(incomplete)-1],
		"incomplete frame":          soundFrame(9)[:headerSize+8],
		"incomplete header":         soundFrame(9)[:headerSize-1],
	} {
		t.Run(name, func(t *testing.T) {
			received := make(chan []byte, 1)
			d := &daemon{serve: func(conn *net.UnixConn) {
				data, _ := io.ReadAll(conn)
				received <- data
			}}
			conn := connectTo(t, d, server{owner: currentUser})
			logIn(t, conn, d, 35, make([]byte, cookieSize))
			write(t, conn, data)
			if name[:2] == "in" { // The program ends in the middle.
				conn.CloseWrite()
			}
			if n, err := conn.Read(make([]byte, 1)); n != 0 || err != io.EOF && !errors.Is(err, unix.ECONNRESET) {
				t.Errorf("the connection continues with %d bytes (%v)", n, err)
			}
			select {
			case got := <-received:
				if name != "incomplete frame" && len(got) > 0 {
					t.Errorf("the daemon has got %q", got)
				}
			case <-time.After(testTimeout):
				t.Error("the connection to the daemon does not end")
			}
		})
	}
}

func TestProxyEnds(t *testing.T) {
	last := bytes.Repeat(soundFrame(1000), 200) // more than fits into the buffer of a socket, but not of two
	t.Run("daemon", func(t *testing.T) {
		d := &daemon{serve: func(conn *net.UnixConn) { conn.Write(last) }}
		conn := connectTo(t, d, server{owner: currentUser})
		logIn(t, conn, d, 35, make([]byte, cookieSize))
		if got, err := io.ReadAll(conn); !bytes.Equal(got, last) || err != nil {
			t.Errorf("got %d bytes (%v), want %d", len(got), err, len(last))
		}
	})
	t.Run("daemon while the program sends", func(t *testing.T) { // It gets everything that the daemon has sent.
		d := &daemon{serve: func(conn *net.UnixConn) { conn.Write(last) }}
		conn := connectTo(t, d, server{owner: currentUser})
		logIn(t, conn, d, 35, make([]byte, cookieSize))
		time.Sleep(20 * time.Millisecond)
		for range 5 {
			conn.Write(newCommand(encodeNumber(20), encodeNumber(1)))
		}
		if got, err := io.ReadAll(conn); !bytes.Equal(got, last) || err != nil && !errors.Is(err, unix.ECONNRESET) {
			t.Errorf("got %d bytes (%v), want %d", len(got), err, len(last))
		}
	})
	t.Run("program", func(t *testing.T) { // The daemon gets everything that the program has sent.
		received := make(chan []byte, 1)
		d := &daemon{serve: func(conn *net.UnixConn) {
			time.Sleep(20 * time.Millisecond)
			data, _ := io.ReadAll(conn)
			received <- data
		}}
		conn := connectTo(t, d, server{owner: currentUser})
		logIn(t, conn, d, 35, make([]byte, cookieSize))
		sound := soundFrame(100 << 10)
		write(t, conn, sound)
		conn.Close()
		if got := <-received; !bytes.Equal(got, sound) {
			t.Errorf("the daemon has got %d bytes, want %d", len(got), len(sound))
		}
	})
	t.Run("missing daemon", func(t *testing.T) { // for example because it starts again
		path := startProxy(t, server{owner: currentUser, address: address{"unix", "/missing/native"}})
		if n, err := dial(t, path).Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("got %d bytes (%v)", n, err)
		}
	})
}

func TestProxyLimit(t *testing.T) {
	d := &daemon{serve: echo}
	path := startProxy(t, server{owner: currentUser, address: address{"unix", d.listen(t)}})
	var connections []*net.UnixConn
	for range maxConnections {
		conn := dial(t, path)
		logIn(t, conn, d, 35, make([]byte, cookieSize))
		connections = append(connections, conn)
	}
	waiting := dial(t, path)
	write(t, waiting, authentication(1, 35, make([]byte, cookieSize)))
	waiting.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := waiting.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("got the error %v although there are too many connections", err)
	}
	connections[7].Close()
	waiting.SetReadDeadline(time.Now().Add(testTimeout))
	expect(t, waiting, newCommand(encodeNumber(commandReply), encodeNumber(1), encodeNumber(35)))
}
