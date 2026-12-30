// Command lab starts the service lab of the integration tests and runs a program on its client. It helps to examine a
// failed test, and to compare pallium with other programs. It is part of the test virtual machines:
//
//	lab                                          open a shell on the client of a lab with all services
//	lab -services socks,tor                      the same with only two services
//	lab -user tester pallium run /tmp/tor.json   run a program as another user
//	lab -check                                   use each service with an ordinary client program
//
// The environment variable PALLIUM_LAB contains the path of a JSON file with all addresses and passwords.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/blechschmidt/pallium/test/services"
)

// descriptionVariable is the environment variable with the path of the description.
const descriptionVariable = "PALLIUM_LAB"

func main() {
	status, err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
	os.Exit(status)
}

func run() (status int, err error) {
	names := flag.String("services", "", "comma-separated list of the services to start (default: all)")
	userName := flag.String("user", "root", "user who runs the program")
	check := flag.Bool("check", false, "use each service with an ordinary client program before anything else")
	logs := flag.String("logs", "", "directory for the logs of the services")
	flag.Parse()

	requested := services.All
	if *names != "" {
		requested = nil
		for name := range strings.SplitSeq(*names, ",") {
			requested = append(requested, services.Service(name))
		}
	}
	account, err := user.Lookup(*userName)
	if err != nil {
		return 0, err
	}
	lab, err := services.New(requested...)
	if err != nil {
		return 0, err
	}

	// The lab has to be stopped in any case. The terminal sends SIGINT to the program as well, which decides what to do.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	startCtx, cancelStart := signal.NotifyContext(ctx, os.Interrupt)
	defer cancelStart()

	defer func() {
		if *logs != "" {
			err = errors.Join(err, lab.SaveLogs(*logs))
		}
		err = errors.Join(err, lab.Close())
	}()
	begin := time.Now()
	if err := lab.Start(startCtx); err != nil {
		return 0, err
	}
	fmt.Fprintf(os.Stderr, "The lab has started within %v\n", time.Since(begin).Round(time.Millisecond))
	if *check {
		for _, service := range requested {
			begin := time.Now()
			if err := lab.Check(startCtx, service); err != nil {
				return 0, err
			}
			fmt.Fprintf(os.Stderr, "%s works (%v)\n", service, time.Since(begin).Round(time.Millisecond))
		}
	}
	cancelStart()
	if *check && flag.NArg() == 0 {
		return 0, nil
	}
	return runProgram(ctx, lab, account, flag.Args())
}

// runProgram runs a program on the client and returns its exit status.
func runProgram(ctx context.Context, lab *services.Lab, account *user.User, args []string) (int, error) {
	directory, err := os.MkdirTemp("", "pallium-lab-description-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(directory)
	description, err := json.MarshalIndent(lab, "", "  ")
	if err != nil {
		return 0, err
	}
	path := filepath.Join(directory, "lab.json")
	if err := errors.Join(os.Chmod(directory, 0o755), os.WriteFile(path, description, 0o644)); err != nil {
		return 0, err
	}
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "%s\nThis shell runs on the client. The lab stops when it ends.\n", description)
		args = []string{"bash"}
	}
	cmd := lab.Client.CommandAs(ctx, account, args[0], args[1:]...)
	cmd.Env = append(cmd.Env, descriptionVariable+"="+path)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The program must not survive the lab. The signal is sent when the thread ends that has started the program.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	err = cmd.Run()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return max(exit.ExitCode(), 1), nil
	}
	return 0, err
}
