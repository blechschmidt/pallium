package tunnel

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// circuitKey is the name under which Tor says whether it can connect to servers.
const circuitKey = "status/circuit-established"

// errControlEnded means that Tor has closed the control connection. This only happens when it ends.
var errControlEnded = errors.New("the control connection has been closed by Tor")

// torControl is the connection through which pallium controls Tor. It belongs to Tor from the beginning, so nobody else can
// use it, and Tor ends as soon as pallium closes it. See https://spec.torproject.org/control-spec/.
type torControl struct {
	conn    net.Conn
	answers *bufio.Reader
}

// newTorControl returns a control connection and the file that Tor needs for it. Close the file after the start of Tor.
func newTorControl() (*torControl, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot create the control connection of Tor: %w", err)
	}
	own, file := os.NewFile(uintptr(fds[0]), "control"), os.NewFile(uintptr(fds[1]), "control")
	defer own.Close()
	conn, err := net.FileConn(own)
	if err != nil {
		file.Close()
		return nil, nil, fmt.Errorf("cannot use the control connection of Tor: %w", err)
	}
	return &torControl{conn, bufio.NewReader(conn)}, file, nil
}

func (c *torControl) close() error { return c.conn.Close() }

// interrupt makes the current command and all following ones fail.
func (c *torControl) interrupt() { c.conn.SetDeadline(time.Unix(1, 0)) }

// hasCircuit says whether Tor can connect to servers.
func (c *torControl) hasCircuit() (bool, error) {
	answer, err := c.command("GETINFO " + circuitKey)
	return slices.Contains(answer, circuitKey+"=1"), err
}

// reset makes Tor forget which circuits it is building, and start again.
func (c *torControl) reset() error {
	_, err := c.command("SIGNAL HUP")
	return err
}

// command sends a command and returns the lines of the answer without their status.
func (c *torControl) command(command string) ([]string, error) {
	if _, err := io.WriteString(c.conn, command+"\r\n"); err != nil {
		return nil, explainControl(err)
	}
	var answer []string
	for {
		line, err := c.answers.ReadString('\n')
		if err != nil {
			return nil, explainControl(err)
		}
		// The last line has a space after the status, and all others have a different character.
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 4 || !strings.HasPrefix(line, "250") {
			return nil, fmt.Errorf("the command %q has not been accepted by Tor: %s", command, line)
		}
		answer = append(answer, line[4:])
		if line[3] == ' ' {
			return answer, nil
		}
	}
}

func explainControl(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, unix.EPIPE) || errors.Is(err, unix.ECONNRESET) {
		return errControlEnded
	}
	return fmt.Errorf("cannot control Tor: %w", err)
}
