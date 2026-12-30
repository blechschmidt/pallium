package session

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"path/filepath"

	"github.com/blechschmidt/pallium/internal/bundle"
	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/tunnel"
)

// bundled contains the programs of a session that are part of pallium itself. They stay on the disk until the session has closed
// them. Usually, the following ones use them, too.
type bundled []*bundle.Unpacked

func (b bundled) close() error {
	var errs []error
	for _, program := range b {
		errs = append(errs, program.Close())
	}
	return errors.Join(errs...)
}

// useBundle makes the session use the programs that are part of pallium, as far as the profile needs them and the global
// configuration does not name others. The caller closes the result when the session has ended.
func (p *plan) useBundle(ctx context.Context, dirs config.Dirs, chain []hops.Hop) (_ bundled, err error) {
	var programs bundled
	defer func() {
		if err != nil {
			programs.close()
		}
	}()
	for _, name := range bundledPrograms(p.Config, chain) {
		program := bundle.Find(name)
		if _, replaced := p.Programs[name]; replaced || program == nil {
			continue
		}
		if err := dirs.CreateCache(); err != nil {
			return nil, err
		}
		unpacked, err := program.Unpack(ctx, dirs.Cache(), func(directory string) {
			level := slog.LevelInfo
			if p.Quiet {
				level = slog.LevelDebug
			}
			slog.Log(ctx, level, "A program that is part of pallium is being unpacked. This is necessary only once.", "program", name,
				"directory", directory)
		})
		if err != nil {
			return nil, err
		}
		programs = append(programs, unpacked)
		p.Programs[name] = ipc.Bytes(unpacked.Path)
		if name == tunnel.Tor {
			p.TorDirectory = ipc.Bytes(filepath.Dir(unpacked.Path))
		}
	}
	return programs, nil
}

// bundledPrograms returns the names of the programs that a session needs and that can be part of pallium.
func bundledPrograms(c config.Config, chain []hops.Hop) []string {
	var names []string
	for _, hop := range chain {
		if hop, ok := hop.(*hops.Tor); ok && cmp.Or(hop.Program, tunnel.Tor) == tunnel.Tor {
			names = append(names, tunnel.Tor)
			break
		}
	}
	if c.Sandbox.GVisor {
		names = append(names, gvisor.Program)
	}
	return names
}
