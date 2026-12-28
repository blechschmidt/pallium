package services

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"
)

// torControl is a connection to the control socket of a Tor process. See the specification of the control protocol:
// https://spec.torproject.org/control-spec/
type torControl struct {
	conn  net.Conn
	lines *bufio.Scanner
}

// dialTorControl connects to the Tor process that has its files in a directory.
func dialTorControl(ctx context.Context, directory string) (*torControl, error) {
	conn, err := new(net.Dialer).DialContext(ctx, "unix", filepath.Join(directory, "control"))
	if err != nil {
		return nil, err
	}
	c := newTorControl(conn)
	if err := c.command("AUTHENTICATE"); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func newTorControl(conn net.Conn) *torControl { return &torControl{conn, bufio.NewScanner(conn)} }

func (c *torControl) close() error { return c.conn.Close() }

// command sends a command that does not return anything.
func (c *torControl) command(command string) error {
	if _, err := fmt.Fprintf(c.conn, "%s\r\n", command); err != nil {
		return err
	}
	if !c.lines.Scan() {
		return errors.Join(errors.New("the control connection has been closed by Tor"), c.lines.Err())
	}
	if answer := c.lines.Text(); !strings.HasPrefix(answer, "250 ") {
		return fmt.Errorf("the command %q has failed: %s", command, answer)
	}
	return nil
}

// waitForDescriptors reads events until all relays that have to know the onion service have confirmed that they do.
// The process must have been asked for the events HS_DESC.
func (c *torControl) waitForDescriptors(ctx context.Context) error {
	defer context.AfterFunc(ctx, func() { c.conn.SetReadDeadline(time.Now()) })()
	pending := make(map[string]bool)
	confirmed := false
	for c.lines.Scan() {
		// 650 HS_DESC <action> <address> <authentication> <relay> ...
		fields := strings.Fields(c.lines.Text())
		if len(fields) < 6 || fields[1] != "HS_DESC" {
			continue
		}
		switch relay := fields[5]; fields[2] {
		case "UPLOAD":
			pending[relay] = true
		case "UPLOADED":
			delete(pending, relay)
			confirmed = true
		}
		if confirmed && len(pending) == 0 {
			return nil
		}
	}
	return errors.Join(fmt.Errorf("%d relays have not confirmed it", len(pending)), c.lines.Err(), context.Cause(ctx))
}
