// Command with-reboot-timer runs a test under a timer that restarts the system unless the network connection still works
// after the test. See test/README.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/blechschmidt/pallium/test/vm/reboottimer"
)

const usage = `Usage: with-reboot-timer [options] -check <url> [-check <url>...] <command> [<argument>...]

Runs a command that can cut the network connection of this system. A systemd timer
restarts the system if the command does not end in time, or if a connection does
not work afterwards. The timer is cancelled only if all checks succeed.

The exit status is that of the command, except for:
  %d  A connection is lost. The timer is still armed, and the system restarts soon.
  %d  The command was not started, for example because the timer could not be armed.

Options:
`

func main() {
	opts := reboottimer.Options{Logf: logf}
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), usage, reboottimer.ExitRebooting, reboottimer.ExitRefused)
		flag.PrintDefaults()
	}
	flag.DurationVar(&opts.After, "after", 10*time.Minute, "time until the system restarts")
	flag.DurationVar(&opts.CheckTimeout, "check-timeout", 30*time.Second, "how long the checks are repeated before they fail")
	flag.Func("check", "`url` of a connection that must work before and after the command: tcp://<host>:<port>, http:// or https://",
		func(s string) error {
			check, err := reboottimer.ParseCheck(s)
			opts.Checks = append(opts.Checks, check)
			return err
		})
	// Invalid options must not look like the exit status of a test.
	flag.CommandLine.Init(os.Args[0], flag.ContinueOnError)
	if err := flag.CommandLine.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			return
		}
		os.Exit(reboottimer.ExitRefused)
	}
	os.Exit(reboottimer.Run(context.Background(), opts, flag.Args()))
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "with-reboot-timer: "+format+"\n", args...)
}
