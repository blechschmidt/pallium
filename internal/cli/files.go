package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/session"
	"github.com/blechschmidt/pallium/internal/transfer"
)

// fileArguments are the arguments that "pallium cp" and "pallium mv" have in common.
type fileArguments struct {
	source, destination string
	from, to            string // names or paths of profiles, or nothing for the host
	index               int
}

func (a *fileArguments) options() []option {
	return []option{
		text("from", "CONFIG", "Source sandbox. By default, the source is on the host.", &a.from),
		text("to", "CONFIG", "Destination sandbox. By default, the destination is on the host.", &a.to),
		sessionOption(&a.index),
	}
}

func (a *fileArguments) arguments() []argument {
	return []argument{
		{placeholder: "<src>", help: "Source path.", target: &a.source},
		{placeholder: "<dst>", help: "Destination path.", target: &a.destination},
	}
}

func copyCommand() command {
	a := new(fileArguments)
	var recursive bool
	return command{
		name: "cp", help: "Copy a file or directory from or to a sandbox.",
		options:        append([]option{flag("r", "recursive", "Copy directories recursively.", &recursive)}, a.options()...),
		arguments:      a.arguments(),
		handlesSignals: true,
		run: func(p *process) (int, error) {
			return p.transfer(a, func(ctx context.Context, source, destination transfer.Location) error {
				return transfer.Copy(ctx, source, destination, recursive)
			})
		},
	}
}

func moveCommand() command {
	a := new(fileArguments)
	return command{
		name: "mv", help: "Move a file or directory from or to a sandbox.",
		options: a.options(), arguments: a.arguments(),
		handlesSignals: true,
		run:            func(p *process) (int, error) { return p.transfer(a, transfer.Move) },
	}
}

// transfer copies or moves files. After Ctrl+C, or if another process or the end of the terminal ends it, nothing incomplete is left
// of a move.
func (p *process) transfer(a *fileArguments, run func(context.Context, transfer.Location, transfer.Location) error) (int, error) {
	ctx := context.Background()
	signals := slices.DeleteFunc([]os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}, signal.Ignored)
	if len(signals) > 0 {
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, signals...)
		defer stop()
		// Pressing Ctrl+C again ends the process immediately. The other signals often come in pairs, for example if a terminal ends.
		context.AfterFunc(ctx, func() { signal.Reset(syscall.SIGINT) })
	}
	err := p.withLocations(ctx, a, run)
	if err != nil && ctx.Err() != nil {
		return p.interrupted(), nil
	}
	return 0, err
}

func (p *process) withLocations(
	ctx context.Context, a *fileArguments, run func(context.Context, transfer.Location, transfer.Location) error,
) error {
	source, err := p.locate(ctx, a.from, a.index)
	if err != nil {
		return err
	}
	defer source.Root.Close() // For the host, it is nil, which has no effect.
	destination := source
	if a.to != a.from {
		if destination, err = p.locate(ctx, a.to, a.index); err != nil {
			return err
		}
		defer destination.Root.Close()
	}
	source.Path, destination.Path = a.source, a.destination
	return run(ctx, source, destination)
}

// locate returns a location in a session of the profile, or on the host if the name of the profile is empty. The path is
// missing.
func (p *process) locate(ctx context.Context, profile string, index int) (transfer.Location, error) {
	if profile == "" {
		return transfer.Location{}, nil
	}
	path, err := p.dirs.ProfilePath(profile)
	if err != nil {
		return transfer.Location{}, err
	}
	s, err := session.Find(ctx, p.dirs, config.FileLocation(path), index)
	if err != nil {
		return transfer.Location{}, fmt.Errorf("%s: %w", profile, explainMissing(err, path))
	}
	root, err := s.OpenRoot(ctx)
	if err != nil {
		return transfer.Location{}, fmt.Errorf("%s: %w", profile, err)
	}
	return transfer.Location{Root: root, Access: s.WithAccess}, nil
}
