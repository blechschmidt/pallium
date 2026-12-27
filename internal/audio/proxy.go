package audio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"

	"github.com/blechschmidt/pallium/internal/relay"
)

// maxConnections is the number of programs that can be connected at the same time. Further ones have to wait. A daemon only accepts
// 64, and other programs of the user need some of them.
const maxConnections = 32

// serve passes on connections of programs until the context is cancelled and the listener has been closed. After that, there are none
// left.
func (s server) serve(ctx context.Context, listener *net.UnixListener) {
	warn := func(err error) { slog.Warn("a program cannot use PulseAudio", "error", err) } // too many open files, for example
	relay.Accept(ctx, listener.AcceptUnix, maxConnections, warn, func(client *net.UnixConn, _ func()) {
		if err := s.connect(ctx, client); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Debug("the connection of a program to PulseAudio has ended", "reason", err)
		}
	})
}

// connect connects a program with the daemon until one of them or the context ends.
func (s server) connect(ctx context.Context, client net.Conn) error {
	defer client.Close()
	daemon, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer daemon.Close()
	defer context.AfterFunc(ctx, func() {
		client.Close()
		daemon.Close()
	})()

	var receiving sync.WaitGroup
	defer receiving.Wait()
	c := connection{server: s, client: client, daemon: daemon}
	receiving.Go(func() {
		c.receive()
		client.Close() // The program does not get anything any more.
	})
	err = c.send()
	var broken brokenError
	if !errors.As(err, &broken) { // Otherwise, the last answers of the daemon are possibly still on their way.
		daemon.Close()
	}
	return err
}

// connection is one between a program and the daemon.
type connection struct {
	server
	client, daemon net.Conn
	// answering is locked while something sends a frame to the program, because the proxy sends frames of its own.
	answering sync.Mutex
}

// brokenError is the reason if the daemon does not receive anything any more.
type brokenError struct{ error }

func (e brokenError) Unwrap() error { return e.error }

// receive passes on frames from the daemon until one of the connections ends.
func (c *connection) receive() {
	for {
		h, err := readHeader(c.daemon)
		if err != nil {
			return
		}
		c.answering.Lock()
		err = pass(c.client, c.daemon, &h)
		c.answering.Unlock()
		if err != nil {
			return
		}
	}
}

// send passes on frames from the program until one of the connections ends.
func (c *connection) send() error {
	for {
		h, err := readHeader(c.client)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.flags()&sharedFlags != 0 {
			return errors.New("the program uses shared memory, although this is not possible")
		}
		if h.channel() == commandChannel {
			err = c.sendCommand(&h)
		} else {
			err = pass(broken{c.daemon}, c.client, &h)
		}
		if err != nil {
			return err
		}
	}
}

// sendCommand passes on a command, or answers with an error if programs must not use it.
func (c *connection) sendCommand(h *header) error {
	content, err := readCommand(c.client, h)
	if err != nil {
		return err
	}
	command, tag, values, err := parseCommand(content)
	if err != nil {
		return err
	}
	if !isPermitted(command) {
		slog.Debug("the program must not use this command of PulseAudio", "command", command)
		c.answering.Lock()
		defer c.answering.Unlock()
		_, err := c.client.Write(newCommand(encodeNumber(commandError), encodeNumber(tag), encodeNumber(errorAccess)))
		return err
	}
	if command == commandAuthentication {
		version, cookie, err := parseAuthentication(values)
		if err != nil {
			return err
		}
		if err := c.sendAuthentication(c.daemon, tag, version, cookie); err != nil {
			return brokenError{err}
		}
		return nil
	}
	if content, err = filterProperties(content); err != nil {
		return err
	}
	_, err = broken{c.daemon}.Write(newCommand(content))
	return err
}

// broken is a writer that marks its errors.
type broken struct{ io.Writer }

func (b broken) Write(data []byte) (int, error) {
	n, err := b.Writer.Write(data)
	if err != nil {
		err = brokenError{err}
	}
	return n, err
}

// pass passes on a frame whose header has already been read. A program can announce more than it sends, so the content is never
// completely in memory.
func pass(to io.Writer, from io.Reader, h *header) error {
	buffer := relay.TakeBuffer()
	defer relay.ReturnBuffer(buffer)
	filled := copy(buffer, h[:])
	for remaining := h.length(); ; filled = 0 {
		size := min(remaining, len(buffer)-filled)
		if _, err := io.ReadFull(from, buffer[filled:filled+size]); err != nil {
			return fmt.Errorf("a frame is incomplete: %w", err)
		}
		if _, err := to.Write(buffer[:filled+size]); err != nil {
			return err
		}
		if remaining -= size; remaining == 0 {
			return nil
		}
	}
}
