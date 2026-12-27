package gui

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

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
// accepts certain users, it has to accept this one as well until no session needs it any more.
func (d *Display) admit(ctx context.Context, server display, cookie []byte, cleanup *sysutil.Cleanup) error {
	programs := d.Programs
	if d.GVisor { // gVisor itself opens the connections of the programs.
		programs = sandbox.Account{}
	}
	uid := os.Getuid()
	if programs.User != nil {
		uid = programs.User.UID
	}
	check := func() error {
		return programs.Act(func() error { return try(ctx, server, cookie) })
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
	id := sha256.Sum256([]byte(server.socket())) // The path itself could be too long for the name of a file.
	state := filepath.Join(d.RuntimeDir, fmt.Sprintf("x11-%x-%d", id, uid))
	if err := shareAccess(ctx, state, check, change, cleanup); err != nil {
		return fmt.Errorf("the user of the programs has no access to the X display %s: %w%s", server, err, nestedAdvice)
	}
	return nil
}

// shareAccess changes the access list of an X server with the given function if the check shows that this is necessary. Several
// sessions can need the same entry. As long as they run, they have a lock on the file at the path, and the last one removes the entry
// together with the file. If the file is empty, the entry does not come from pallium.
func shareAccess(ctx context.Context, path string, check func() error, change func(ctx context.Context, action byte) error,
	cleanup *sysutil.Cleanup) error {
	state, err := openShared(ctx, path, func() (*os.File, error) {
		return os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	})
	if err != nil {
		return err
	}
	cleanup.Add(func() error {
		defer state.Close()
		if alone, err := sysutil.TryLock(state); err != nil || !alone {
			return err
		}
		if info, err := state.Stat(); err != nil || info.Size() > 0 {
			if err := change(context.Background(), hostDelete); err != nil {
				slog.Debug("the X server has possibly ended", "error", err)
			}
		}
		return os.Remove(path)
	})
	var refused refusedError
	if err := check(); !errors.As(err, &refused) {
		return err
	}
	// This comes first. If the session is killed, the next one removes the entry.
	if _, err := state.WriteString("added"); err != nil {
		return err
	}
	return change(ctx, hostInsert)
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
