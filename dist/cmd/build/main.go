// Command build builds the files of a release of pallium. See "Building" in README.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/blechschmidt/pallium/dist"
)

// again is set in the environment if this program has started itself.
const again = "PALLIUM_BUILD_AGAIN"

const usage = `Usage: go run ./dist/cmd/build [-o directory] [name...]

Builds the files with the given names, and a file %s with their checksums.
Without names, it builds all of them:

  %s

Options:
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("build", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), usage, dist.Checksums, strings.Join(dist.Files(), "\n  "))
		flags.PrintDefaults()
	}
	output := flags.String("o", "dist/bin", "`directory` for the files")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if version := dist.Toolchain(); runtime.Version() != version {
		if os.Getenv(again) != "" {
			return fmt.Errorf("the go command uses %s instead of %s", runtime.Version(), version)
		}
		return runWith(ctx, version, args)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	return dist.Build(ctx, dist.Options{
		Repository: ".", Output: *output, Downloads: filepath.Join(cache, "pallium-dist"), Names: flags.Args(),
		Logf: func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) },
	})
}

// runWith runs this program again with the version of Go that compiles the releases. The bundle depends on it, too, because the
// compression is part of the standard library.
func runWith(ctx context.Context, version string, args []string) error {
	cmd := exec.CommandContext(ctx, "go", append([]string{"run", "./dist/cmd/build"}, args...)...)
	cmd.Env = append(dist.Environment(), again+"=1")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("with %s: %w", version, err)
	}
	return nil
}
