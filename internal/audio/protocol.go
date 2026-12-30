package audio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"slices"

	"golang.org/x/sys/unix"
)

// The native protocol of PulseAudio consists of frames. Each of them contains sound for a channel, or a command. All numbers have the
// byte order of the network.
const (
	// headerSize is the size of what precedes the content of a frame: its length, the channel, a position in the stream, which
	// consists of two numbers, and flags.
	headerSize = 5 * 4
	// commandChannel is the channel of commands.
	commandChannel = math.MaxUint32
	// maxFrame is the maximum length of the content.
	maxFrame = 16 << 20
	// maxCommand is the maximum length of a command that the proxy accepts. The longest ones contain the icon of a program.
	maxCommand = 1 << 20
	// sharedFlags are set if the content is somewhere else in shared memory.
	sharedFlags = 0xff000000
)

// A command consists of values with a type. The first two are the number of the command and a tag, which is also part of the answer.
// For the other types, see properties.go.
const (
	typeNumber = 'L'
	typeBytes  = 'x'
	numberSize = 1 + 4
)

// The following numbers are those of commands.
const (
	commandError          = 0
	commandReply          = 2
	commandAuthentication = 8
)

const (
	// errorAccess is the error if somebody lacks a permission.
	errorAccess = 1
	// versionMask extracts the version from the first value of the authentication. The other bits say that a program can share
	// memory or pass on file descriptors. The proxy cannot do either.
	versionMask = 0xffff
	// oldVersion is a version of the protocol that all daemons still support.
	oldVersion = 13
)

// permittedCommands are the commands that programs can use. Together, they are sufficient for playing and recording sound, and for
// the settings of the devices.
//
// The daemon knows further ones, which affect more than sound: they load modules, which have access to files and to the network, end
// the daemon, disconnect other programs, or have a meaning that depends on a module.
var permittedCommands = []struct{ first, last uint32 }{
	{3, 6},    // creating and deleting streams
	{8, 19},   // authentication, the name of the program, latency, and short sounds that the daemon stores
	{20, 35},  // information about everything, and about changes
	{36, 47},  // volume, pausing, default devices, names of streams
	{57, 60},  // recording
	{67, 75},  // moving and muting streams, suspending devices, buffers
	{80, 85},  // properties of programs and streams
	{88, 90},  // cards
	{96, 100}, // ports, volume of recordings, latency of ports
}

func isPermitted(command uint32) bool {
	return slices.ContainsFunc(permittedCommands, func(r struct{ first, last uint32 }) bool { return r.first <= command && command <= r.last })
}

// header is the beginning of a frame.
type header [headerSize]byte

func (h *header) length() int { return int(binary.BigEndian.Uint32(h[0:])) }

func (h *header) channel() uint32 { return binary.BigEndian.Uint32(h[4:]) }

func (h *header) flags() uint32 { return binary.BigEndian.Uint32(h[16:]) }

// readHeader reads the beginning of a frame. The error is io.EOF if there is no further one.
func readHeader(from io.Reader) (h header, err error) {
	if _, err := io.ReadFull(from, h[:]); err != nil {
		return h, err
	}
	if length := binary.BigEndian.Uint32(h[0:]); length > maxFrame {
		return h, fmt.Errorf("a frame has %d bytes", length)
	}
	return h, nil
}

// readCommand reads the content of a frame with a command.
func readCommand(from io.Reader, h *header) ([]byte, error) {
	if length := h.length(); length > maxCommand {
		return nil, fmt.Errorf("a command has %d bytes", length)
	}
	content := make([]byte, h.length())
	_, err := io.ReadFull(from, content)
	return content, err
}

// newCommand returns a frame with a command.
func newCommand(values ...[]byte) []byte {
	content := slices.Concat(values...)
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, headerSize+len(content)), uint32(len(content)))
	frame = binary.BigEndian.AppendUint32(frame, commandChannel)
	return append(append(frame, make([]byte, 3*4)...), content...)
}

func encodeNumber(number uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{typeNumber}, number)
}

func encodeBytes(data []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{typeBytes}, uint32(len(data))), data...)
}

// parseNumber removes a number from the beginning of a command.
func parseNumber(content []byte) (number uint32, rest []byte, err error) {
	if len(content) < numberSize || content[0] != typeNumber {
		return 0, nil, errors.New("a command does not contain the expected number")
	}
	return binary.BigEndian.Uint32(content[1:]), content[numberSize:], nil
}

// parseCommand returns the number of a command, its tag and everything else.
func parseCommand(content []byte) (command, tag uint32, values []byte, err error) {
	if command, values, err = parseNumber(content); err == nil {
		tag, values, err = parseNumber(values)
	}
	return command, tag, values, err
}

// parseAuthentication returns the version of the protocol and the cookie from the values of the corresponding command.
func parseAuthentication(values []byte) (version uint32, cookie []byte, err error) {
	if version, values, err = parseNumber(values); err != nil {
		return 0, nil, err
	}
	if len(values) != 1+4+cookieSize || values[0] != typeBytes || binary.BigEndian.Uint32(values[1:]) != cookieSize {
		return 0, nil, errors.New("the authentication does not contain a cookie")
	}
	return version & versionMask, values[1+4:], nil
}

// sendAuthentication sends the command for the authentication, together with the identity of the user. Without a cookie of the user,
// the one of the program remains.
func (s server) sendAuthentication(to net.Conn, tag, version uint32, cookie []byte) error {
	if s.cookie != nil {
		cookie = s.cookie
	}
	frame := newCommand(encodeNumber(commandAuthentication), encodeNumber(tag), encodeNumber(version), encodeBytes(cookie))
	socket, isUnix := to.(*net.UnixConn)
	if !isUnix {
		_, err := to.Write(frame)
		return err
	}
	identity := unix.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}
	if user := s.owner.User; user != nil {
		identity.Uid, identity.Gid = uint32(user.UID), uint32(user.GID)
	}
	for len(frame) > 0 {
		// The daemon looks at the identity that comes with the last part.
		n, _, err := socket.WriteMsgUnix(frame, unix.UnixCredentials(&identity), nil)
		if err != nil {
			return err
		}
		frame = frame[n:]
	}
	return nil
}

// authenticate returns an error if the daemon does not accept the user.
func (s server) authenticate(conn net.Conn) error {
	if err := s.sendAuthentication(conn, 0, oldVersion, make([]byte, cookieSize)); err != nil {
		return err
	}
	h, err := readHeader(conn)
	if err == nil && h.channel() != commandChannel {
		err = errors.New("it does not use the protocol of PulseAudio")
	}
	if err != nil {
		return err
	}
	content, err := readCommand(conn, &h)
	if err != nil {
		return err
	}
	answer, _, values, err := parseCommand(content)
	switch {
	case err != nil:
		return err
	case answer == commandReply:
		return nil
	case answer != commandError:
		return fmt.Errorf("it answers with the command %d", answer)
	}
	code, _, err := parseNumber(values)
	if err == nil && code != errorAccess {
		err = fmt.Errorf("it reports the error %d", code)
	}
	if err == nil {
		err = errors.New("it refuses access")
	}
	return err
}
