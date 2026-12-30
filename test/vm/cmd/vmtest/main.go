// Command vmtest runs the integration tests in disposable virtual machines. See test/README.md.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/blechschmidt/pallium/test/vm"
)

const usage = `Usage: vmtest <command> [options]

Commands:
  run [options] [<name>...]   Run the integration tests, each shard in its own virtual machine.
                              The names are those of shards or of groups of shards.
  list [options] [<name>...]  List the shards, or only those with these names and in these groups
  shell [options]             Start a virtual machine and open a shell in it
  image                       Create the disk image, if necessary, and print its directory
  key                         Print the key of the disk image, which changes with its content
  info                        Show what vmtest would use on this system
  clean                       Delete images and downloads that are not needed any more

"vmtest <command> -h" explains the options. All files are kept in the directory
$PALLIUM_VM_CACHE, by default pallium-vm in the cache directory of the user.
`

// The exit statuses.
const (
	exitFailedTests = 1
	exitError       = 2
)

// errFailedTests is returned if everything worked, except for the tests.
var errFailedTests = errors.New("some tests have failed")

// errIncomplete is returned if the result of some tests is unknown.
var errIncomplete = errors.New("some tests could not be run")

func main() {
	// The first signal stops the virtual machines, the second one ends the program immediately.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	err := run(ctx, os.Args[1:])
	switch {
	case errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errFailedTests):
		os.Exit(exitFailedTests)
	case err != nil:
		logf("Error: %v", err)
		os.Exit(exitError)
	}
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("no command")
	}
	commands := map[string]func(context.Context, *flag.FlagSet, []string) error{
		"run": runCommand, "list": listCommand, "shell": shellCommand, "image": imageCommand,
		"key": keyCommand, "info": infoCommand, "clean": cleanCommand,
	}
	command, ok := commands[args[0]]
	switch {
	case ok:
		return command(ctx, flag.NewFlagSet("vmtest "+args[0], flag.ContinueOnError), args[1:])
	case args[0] == "-h" || args[0] == "-help" || args[0] == "--help" || args[0] == "help":
		fmt.Print(usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// parse parses the options of a command that has no other arguments.
func parse(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	return nil
}

// The descriptions of options that several commands have.
var (
	systemUsage = "use the unmodified image of another `system` and a release of pallium: " + strings.Join(vm.Systems(), ", ")
	// The bundle is the only one that contains what the tests need.
	releaseUsage = "`path` of the release for other systems, instead of building one from the repository"
)

func runCommand(ctx context.Context, flags *flag.FlagSet, args []string) error {
	adHoc := vm.Shard{Name: "selected"}
	flags.StringVar(&adHoc.Tests, "run", "", "run the tests that match this `regexp`, instead of shards")
	flags.StringVar(&adHoc.User, "user", "root", "with -run: `user` that runs the tests, root or "+vm.TestUser)
	flags.StringVar(&adHoc.System, "system", "", "with -run: "+systemUsage)
	flags.BoolVar(&adHoc.RebootTimer, "reboot-timer", false, "with -run: use with-reboot-timer, for tests that route all traffic")
	flags.BoolVar(&adHoc.Internet, "internet", false, "with -run: give the virtual machine access to the internet")
	flags.IntVar(&adHoc.TimeoutSeconds, "timeout", 0, "with -run: time limit in `seconds`, assuming KVM (default 600)")
	release := flags.String("release", "", releaseUsage)
	jobs := flags.Int("j", 0, "maximum number of virtual machines at the same time (default: as many as the system can run)")
	logs := flags.String("logs", "", "`directory` for the logs (default: logs/run in the cache directory)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	repository, err := findRepository()
	if err != nil {
		return err
	}
	var shards []vm.Shard
	if adHoc.Tests != "" {
		if flags.NArg() > 0 {
			return errors.New("-run cannot be combined with the names of shards")
		}
		if err := adHoc.Validate(); err != nil {
			return err
		}
		shards = []vm.Shard{adHoc}
	} else {
		if shards, err = vm.LoadShards(filepath.Join(repository, vm.ShardsFile)); err != nil {
			return err
		}
		if shards, err = vm.SelectShards(shards, flags.Args()); err != nil {
			return err
		}
	}
	h, err := vm.NewHarness(logf)
	if err != nil {
		return err
	}
	if *logs == "" {
		*logs = filepath.Join(h.CacheDir(), "logs", "run")
	}
	logDir, err := filepath.Abs(*logs)
	if err != nil {
		return err
	}
	results, err := h.Run(ctx, shards, vm.RunOptions{
		Repository: repository, LogDir: logDir, Release: *release, Jobs: *jobs, Output: os.Stdout,
	})
	if err != nil {
		return err
	}
	return report(results)
}

// report prints a summary and returns an error if a shard has not passed.
func report(results []vm.Result) error {
	failed, incomplete := false, false
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "\nGROUP\tSHARD\tRESULT\tTIME\tPASSED\tFAILED\tSKIPPED\tLOGS")
	for _, r := range results {
		duration := time.Duration(r.Seconds * float64(time.Second)).Round(time.Second)
		fmt.Fprintf(table, "%s\t%s\t%s\t%v\t%d\t%d\t%d\t%s\n", r.Group, r.Shard, r.Status, duration, r.Passed, r.Failed, r.Skipped, r.Dir)
		switch r.Status {
		case vm.Passed:
		case vm.Broken:
			incomplete = true
		default:
			failed = true
		}
	}
	if err := table.Flush(); err != nil {
		return err
	}
	switch {
	case incomplete:
		return errIncomplete
	case failed:
		return errFailedTests
	default:
		return nil
	}
}

func listCommand(_ context.Context, flags *flag.FlagSet, args []string) error {
	groups := flags.Bool("groups", false, "list the names of the groups instead of the shards")
	asJSON := flags.Bool("json", false, "print the names as a JSON array, for example for the matrix of a CI workflow")
	if err := flags.Parse(args); err != nil {
		return err
	}
	repository, err := findRepository()
	if err != nil {
		return err
	}
	shards, err := vm.LoadShards(filepath.Join(repository, vm.ShardsFile))
	if err != nil {
		return err
	}
	if shards, err = vm.SelectShards(shards, flags.Args()); err != nil {
		return err
	}
	names := vm.Groups(shards)
	if !*groups {
		names = nil
		for _, s := range shards {
			names = append(names, s.Name)
		}
	}
	switch {
	case *asJSON:
		return json.NewEncoder(os.Stdout).Encode(names)
	case *groups:
		fmt.Println(strings.Join(names, "\n"))
		return nil
	}
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "GROUP\tSHARD\tSYSTEM\tUSER\tREBOOT TIMER\tTESTS\tDESCRIPTION")
	for _, s := range shards {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%v\t%s\t%s\n", s.Group, s.Name, cmp.Or(s.System, "test image"), s.User, s.RebootTimer, s.Tests, s.Description)
	}
	return table.Flush()
}

func shellCommand(ctx context.Context, flags *flag.FlagSet, args []string) error {
	var options vm.ShellOptions
	flags.StringVar(&options.User, "user", "root", "`user` in the virtual machine, root or "+vm.TestUser)
	flags.StringVar(&options.System, "system", "", systemUsage)
	flags.StringVar(&options.Release, "release", "", releaseUsage)
	flags.BoolVar(&options.Internet, "internet", false, "give the virtual machine access to the internet")
	if err := parse(flags, args); err != nil {
		return err
	}
	var err error
	if options.Repository, err = findRepository(); err != nil {
		return err
	}
	h, err := vm.NewHarness(logf)
	if err != nil {
		return err
	}
	return h.Shell(ctx, options)
}

func imageCommand(ctx context.Context, flags *flag.FlagSet, args []string) error {
	if err := parse(flags, args); err != nil {
		return err
	}
	h, err := vm.NewHarness(logf)
	if err != nil {
		return err
	}
	image, err := h.Image(ctx)
	if err != nil {
		return err
	}
	fmt.Println(image.Dir())
	return nil
}

func keyCommand(_ context.Context, flags *flag.FlagSet, args []string) error {
	if err := parse(flags, args); err != nil {
		return err
	}
	fmt.Println(vm.ImageKey())
	return nil
}

func infoCommand(ctx context.Context, flags *flag.FlagSet, args []string) error {
	if err := parse(flags, args); err != nil {
		return err
	}
	h, err := vm.NewHarness(logf)
	if err != nil {
		return err
	}
	return h.Info(ctx, os.Stdout)
}

func cleanCommand(ctx context.Context, flags *flag.FlagSet, args []string) error {
	if err := parse(flags, args); err != nil {
		return err
	}
	h, err := vm.NewHarness(logf)
	if err != nil {
		return err
	}
	return h.Clean(ctx)
}

// findRepository returns the root directory of the module that contains the current directory.
func findRepository() (string, error) {
	cmd := exec.Command("go", "env", "GOMOD")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go env GOMOD: %w", err)
	}
	path := strings.TrimSpace(string(out))
	if filepath.Base(path) != "go.mod" {
		return "", errors.New("vmtest must be started in the repository of pallium")
	}
	return filepath.Dir(path), nil
}
