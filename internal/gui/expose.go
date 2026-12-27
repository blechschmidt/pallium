package gui

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// nestedAdvice is what a user can do if programs cannot use the display directly.
const nestedAdvice = `. Set the property "gui" to true instead, so that they use an X server of their own`

// expose gives the programs direct access to the display of the user.
func (d *Display) expose(ctx context.Context, cleanup *sysutil.Cleanup) error {
	server, cookie, err := d.userDisplay(ctx, cleanup)
	if err != nil {
		return err
	}
	if !server.isLocal() {
		return fmt.Errorf("the programs cannot reach the X display %s from the network of the session%s", server, nestedAdvice)
	}
	if _, err := os.Stat(server.socket()); errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("the X display %s only has a socket in the network of the host, which the programs cannot reach%s", server, nestedAdvice)
	} else if err != nil {
		return err
	}
	if d.Root {
		if err := d.admit(ctx, server, cookie, cleanup); err != nil {
			return err
		}
	}
	return d.provide(ctx, display{number: server.number, screen: server.screen}, server.socket(), cookie, cleanup)
}

// admit makes sure that the programs can use the display, although they run as another user than its owner. If the server only
// accepts certain users, it has to accept this one as well for the duration of the session.
func (d *Display) admit(ctx context.Context, server display, cookie []byte, cleanup *sysutil.Cleanup) error {
	programs := d.Programs
	if d.GVisor { // gVisor itself opens the connections of the programs.
		programs = sandbox.Account{}
	}
	uid := os.Getuid()
	if programs.User != nil {
		uid = programs.User.UID
	}
	err := programs.Act(func() error { return try(ctx, server, cookie) })
	var refused refusedError
	switch {
	case err == nil:
		return nil
	case !errors.As(err, &refused):
		return fmt.Errorf("the user of the programs has no access to the X display %s: %w%s", server, err, nestedAdvice)
	}
	change := func(ctx context.Context, action byte) error {
		return d.Owner.Act(func() error {
			c, err := connect(ctx, server, cookie)
			if err != nil {
				return err
			}
			defer c.close()
			return c.changeHosts(ctx, action, userHost(uid))
		})
	}
	if err := change(ctx, hostInsert); err != nil {
		return fmt.Errorf("cannot give the user of the programs access to the X display %s: %w", server, err)
	}
	cleanup.Add(func() error {
		if err := change(context.Background(), hostDelete); err != nil {
			slog.Debug("the X server has possibly ended", "error", err)
		}
		return nil
	})
	return nil
}

// connect connects to an X server with a cookie, which can be nil.
func connect(ctx context.Context, server display, cookie []byte) (*client, error) {
	conn, err := dial(ctx, server)
	if err != nil {
		return nil, err
	}
	return open(ctx, conn, cookie)
}

// try returns the error if there is no access to an X server.
func try(ctx context.Context, server display, cookie []byte) error {
	c, err := connect(ctx, server, cookie)
	if err != nil {
		return err
	}
	return c.close()
}
