package vm

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// bannerTimeout is how long the SSH server may take to answer. It is short, because QEMU accepts connections even
	// if the guest does not respond.
	bannerTimeout = 3 * time.Second
	// handshakeTimeout is longer, because the guest is slow without hardware virtualization.
	handshakeTimeout = 60 * time.Second
	// keepAliveInterval and keepAliveTimeout determine when a connection counts as lost.
	keepAliveInterval = 5 * time.Second
	keepAliveTimeout  = 30 * time.Second
)

// errConnectionLost is returned if a command could not be executed, or if its result is unknown.
var errConnectionLost = errors.New("no connection to the virtual machine")

// commandFailedError is returned if a command in the guest has failed.
type commandFailedError struct {
	command string
	status  int
	stderr  string
}

func (e *commandFailedError) Error() string {
	return fmt.Sprintf("command %q in the virtual machine failed with status %d: %s", e.command, e.status, e.stderr)
}

// run executes a shell command in the guest as root. stdin and stdout may be nil.
func (m *machine) run(ctx context.Context, command string, stdin io.Reader, stdout io.Writer) error {
	var stderr bytes.Buffer
	err := m.runWithStderr(ctx, command, stdin, stdout, &stderr)
	var failed *commandFailedError
	if errors.As(err, &failed) {
		failed.stderr = strings.TrimSpace(stderr.String())
	}
	return err
}

// runWithStderr is like run, but the caller receives the error output.
func (m *machine) runWithStderr(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
	client, err := m.connect(ctx)
	if err != nil {
		return err
	}
	// Closing the connection is the only way to interrupt an operation of the ssh package.
	defer context.AfterFunc(ctx, func() { m.disconnect(client) })()
	session, err := client.NewSession()
	if err != nil {
		m.disconnect(client)
		return errors.Join(ctx.Err(), fmt.Errorf("%w: %w", errConnectionLost, err))
	}
	defer session.Close()
	session.Stdin, session.Stdout, session.Stderr = stdin, stdout, stderr
	err = session.Run(command)
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &exit) && exit.Signal() == "":
		return &commandFailedError{command: command, status: exit.ExitStatus()}
	default:
		// This includes commands that were killed, for example because the guest shuts down.
		return errors.Join(ctx.Err(), fmt.Errorf("%w: %w", errConnectionLost, err))
	}
}

// output executes a shell command in the guest as root and returns its standard output without the final newline.
func (m *machine) output(ctx context.Context, command string) (string, error) {
	var stdout bytes.Buffer
	err := m.run(ctx, command, nil, &stdout)
	return strings.TrimRight(stdout.String(), "\n"), err
}

// connect returns the current SSH connection, or tries once to establish a new one.
func (m *machine) connect(ctx context.Context) (*ssh.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil {
		return m.client, nil
	}
	client, err := m.dial(ctx)
	if err != nil {
		return nil, errors.Join(ctx.Err(), fmt.Errorf("%w: %w", errConnectionLost, err))
	}
	m.client = client
	go m.keepAlive(client)
	return client, nil
}

// disconnect closes a connection. The next command establishes a new one.
func (m *machine) disconnect(client *ssh.Client) {
	client.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client == client {
		m.client = nil
	}
}

func (m *machine) dial(ctx context.Context) (*ssh.Client, error) {
	address := fmt.Sprintf("127.0.0.1:%d", m.port)
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	conn.SetDeadline(time.Now().Add(bannerTimeout))
	reader := bufio.NewReader(conn)
	if _, err := reader.Peek(1); err != nil {
		conn.Close()
		return nil, fmt.Errorf("the SSH server does not answer: %w", err)
	}
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	c, channels, requests, err := ssh.NewClientConn(bufferedConn{conn, reader}, address, &ssh.ClientConfig{
		User:              "root",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(m.image.clientKey)},
		HostKeyCallback:   ssh.FixedHostKey(m.image.hostKey),
		HostKeyAlgorithms: []string{m.image.hostKey.Type()},
	})
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, channels, requests), nil
}

// keepAlive closes the connection if the guest does not answer any more.
func (m *machine) keepAlive(client *ssh.Client) {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		client.Wait()
	}()
	for {
		answered := make(chan error, 1)
		go func() {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			answered <- err
		}()
		select {
		case err := <-answered:
			if err != nil {
				m.disconnect(client)
				return
			}
		case <-time.After(keepAliveTimeout):
			m.disconnect(client)
			return
		case <-closed:
			m.disconnect(client)
			return
		}
		select {
		case <-time.After(keepAliveInterval):
		case <-closed:
			m.disconnect(client)
			return
		}
	}
}

// bufferedConn is a connection from which data was read in advance.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// waitForGuest waits until the guest accepts commands and returns the ID of its current boot. If previous is not empty,
// it waits for a different boot.
func (m *machine) waitForGuest(ctx context.Context, previous string) (bootID string, err error) {
	for {
		bootID, err = m.output(ctx, "cat /proc/sys/kernel/random/boot_id")
		if err == nil && bootID != previous {
			return bootID, nil
		}
		select {
		case <-m.stopped:
			return "", m.exitError()
		case <-ctx.Done():
			return "", errors.Join(ctx.Err(), err)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// quote quotes a string for the shell of the guest.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
