package session

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/blechschmidt/pallium/internal/audio"
	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/gui"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// desktop is the access of the programs in the sandbox to the desktop of the user.
type desktop struct {
	display *gui.Display
	sound   audio.Sound
	// guestServer provides the socket for sound on gVisor. It is nil if there is none.
	guestServer *netns.Process
	programs    *netns.User
}

// connectDesktop provides what the profile says about the desktop. If it does not say anything, this cannot fail.
func connectDesktop(ctx context.Context, p plan, directory Dir, cleanup *sysutil.Cleanup) (_ *desktop, err error) {
	settings, d := p.Config.Sandbox, new(desktop)
	var owner sandbox.Account
	if settings.GUI != config.GUIUnchanged || settings.Audio {
		if owner, err = sandbox.OwnerOf(p.Owner, p.Root); err != nil {
			return nil, err
		}
	}
	if d.programs = p.Account.User; !p.Root {
		d.programs = &netns.User{UID: p.User.UID, GID: p.User.GID}
	}
	if settings.Audio {
		d.sound, err = audio.Start(ctx, audio.Settings{
			Owner: owner, Programs: p.Account, GVisor: settings.GVisor, Directory: string(directory), RuntimeDir: string(p.RuntimeDir),
		}, cleanup)
		if err != nil {
			return nil, err
		}
		cleanup.Add(func() error {
			if d.guestServer == nil {
				return nil
			}
			return d.guestServer.Close() // It has already ended together with the namespaces.
		})
	}
	d.display, err = gui.Start(ctx, gui.Settings{
		Mode: settings.GUI, Root: p.Root, Owner: owner, Programs: p.Account, GVisor: settings.GVisor,
		Directory: string(directory), RuntimeDir: string(p.RuntimeDir), Hostname: settings.Hostname, Tools: p.programs(),
	}, cleanup)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// await waits until the namespaces of the programs can use the mounts.
func (d *desktop) await(ctx context.Context) error { return d.display.AwaitServer(ctx) }

// mounts returns the mounts for the namespaces of the programs. They have to come after those of the sandbox.
func (d *desktop) mounts() []netns.Mount { return slices.Concat(d.display.Mounts(), d.sound.Mounts) }

// complete finishes the setup as soon as programs can start in the namespaces, and waits until everything is available.
func (d *desktop) complete(ctx context.Context, set *netns.Namespace) (err error) {
	if socket := d.sound.GuestSocket; socket != nil {
		if d.guestServer, err = set.ServeOnGuest(ctx, *socket, d.programs); err != nil {
			return fmt.Errorf("cannot provide sound: %w", err)
		}
		go func() {
			<-d.guestServer.Done()
			if ctx.Err() == nil { // for example because a program has ended all others
				slog.Error("Programs cannot use sound any more.")
			}
		}()
	}
	return d.display.AwaitWindows(ctx)
}

// access returns what the programs need to know.
func (d *desktop) access() desktopAccess {
	return desktopAccess{Display: d.display.Access, Sound: d.sound.Access}
}

// desktopAccess is what programs need to know in order to use the desktop of the user.
type desktopAccess struct {
	Display gui.Access   `json:"display,omitzero"`
	Sound   audio.Access `json:"sound,omitzero"`
}

// Environment returns the environment for a program in the sandbox.
func (a desktopAccess) Environment(env []string) []string {
	return a.Sound.Environment(a.Display.Environment(env))
}
