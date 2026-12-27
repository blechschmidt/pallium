// Command firefox_wrapper starts Firefox with settings from the command line, which are otherwise available on the page about:config.
//
// In particular, it can start the Tor Browser without Tor. For this, it has to run the launcher of the browser with the environment
// variable TOR_SKIP_LAUNCH=1 and the following settings:
//
//	TOR_SKIP_LAUNCH=1 firefox_wrapper -d ~/.local/share/torbrowser/tbb/x86_64/tor-browser/Browser \
//		-s network.dns.disabled false -s network.proxy.type 0 -s extensions.torbutton.use_nontor_proxy true torbrowser-launcher
//
// The option -d contains the directory in which the launcher has installed the browser.
//
// The wrapper adds a policy to the installation of the browser. Only the programs that it starts see this version, and what they
// change in the directory of the installation is lost at the end. The Tor Browser also stores its profile there, so that it uses Tor
// again when it is started in the usual way.
//
// To build the program, run this command in the directory of the repository:
//
//	go build ./extra/tor-browser/firefox_wrapper
package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const usage = `usage: firefox_wrapper [-h] [-s NAME VALUE]... [-d DIRECTORY] [COMMAND...]

Firefox wrapper for configuring about:config settings through the CLI.

  COMMAND                       command to run (default: firefox)
  -h, --help                    show this help and exit
  -s, --setting NAME VALUE      setting; the value is a number, true, false, or a text, which can be in quotation marks
  -d, --install-dir DIRECTORY   directory in which Firefox is installed (default: /usr/lib/firefox)
`

const (
	role = "firefox-wrapper"
	// policiesName is the name of the file in which Firefox finds policies.
	policiesName = "policies.json"
	// distributionDirectory contains this file. It is relative to the directory of the installation.
	distributionDirectory = "distribution"
	// maxPolicies is the maximum size of this file.
	maxPolicies = 16 << 20
	// signalStatus is the exit status of shells for a program that a signal has ended, minus the number of the signal.
	signalStatus = 128
)

// systemDirectory can contain the file as well. In this case, most versions of Firefox ignore the other one.
var systemDirectory = "/etc/firefox/policies"

func init() { reexec.Register(role, func([]string) int { return finish(runInside()) }) }

func main() {
	reexec.Init()
	os.Exit(finish(run(os.Args[1:])))
}

// finish returns the exit status after it has shown the error, if there is one.
func finish(status int, err error) int {
	if err == nil {
		return status
	}
	fmt.Fprintln(os.Stderr, "Error:", err)
	return max(status, 1)
}

// arguments are those of the command line.
type arguments struct {
	settings   map[string]any
	installDir string
	command    []string
	help       bool
}

func parseArguments(args []string) (arguments, error) {
	result := arguments{settings: make(map[string]any), installDir: "/usr/lib/firefox", command: []string{"firefox"}}
	for len(args) > 0 {
		option, values := args[0], args[1:]
		if name, value, found := strings.Cut(option, "="); found && strings.HasPrefix(option, "--") {
			option, values = name, append([]string{value}, values...)
		}
		switch option {
		case "-h", "--help":
			result.help = true
			return result, nil
		case "-s", "--setting":
			if len(values) < 2 {
				return arguments{}, fmt.Errorf("the option %s requires a name and a value", option)
			}
			result.settings[values[0]] = parseValue(values[1])
			args = values[2:]
		case "-d", "--install-dir":
			if len(values) < 1 {
				return arguments{}, fmt.Errorf("the option %s requires a directory", option)
			}
			result.installDir = values[0]
			args = values[1:]
		default:
			if option == "--" {
				args = values
			} else if len(option) > 1 && option[0] == '-' {
				return arguments{}, fmt.Errorf("unknown option %s", option)
			}
			if len(args) > 0 {
				result.command = args
			}
			return result, nil
		}
	}
	return result, nil
}

// parseValue returns a value in the type that Firefox expects.
func parseValue(text string) any {
	for _, quote := range []string{`"`, "'"} {
		if len(text) >= 2 && strings.HasPrefix(text, quote) && strings.HasSuffix(text, quote) {
			return text[1 : len(text)-1]
		}
	}
	if number, ok := new(big.Int).SetString(strings.TrimSpace(text), 10); ok {
		return json.Number(number.String())
	}
	switch strings.ToLower(text) {
	case "true":
		return true
	case "false":
		return false
	}
	return text
}

// preference is a setting in the format of a policy.
type preference struct {
	Value  any
	Status string
}

// addSettings returns the content of a file with policies after adding the settings. Other policies in the file remain.
func addSettings(content []byte, settings map[string]any) ([]byte, error) {
	document, policies, preferences := make(map[string]json.RawMessage), make(map[string]json.RawMessage), make(map[string]json.RawMessage)
	for _, level := range []struct {
		content []byte
		value   *map[string]json.RawMessage
	}{{content, &document}, {nil, &policies}, {nil, &preferences}} {
		switch level.value {
		case &policies:
			level.content = document["policies"]
		case &preferences:
			level.content = policies["Preferences"]
		}
		if len(level.content) == 0 {
			continue
		}
		if err := json.Unmarshal(level.content, level.value); err != nil {
			return nil, err
		}
		if *level.value == nil { // The content is null.
			*level.value = make(map[string]json.RawMessage)
		}
	}
	for name, value := range settings {
		encoded, err := json.Marshal(preference{Value: value, Status: "user"})
		if err != nil {
			return nil, err
		}
		preferences[name] = encoded
	}
	var err error
	if policies["Preferences"], err = json.Marshal(preferences); err != nil {
		return nil, err
	}
	if document["policies"], err = json.Marshal(policies); err != nil {
		return nil, err
	}
	return json.Marshal(document)
}

// plan is the message to the process in the new namespaces.
type plan struct {
	Overlays []overlay
	Command  []ipc.Bytes
	Root     bool
	Owner    sandbox.Account
}

// overlay adds a file with policies to a directory.
type overlay struct {
	Directory, Name ipc.Bytes
	Content         []byte
}

// overlays returns what is necessary so that Firefox finds the settings.
func overlays(installDir string, settings map[string]any) ([]overlay, error) {
	if info, err := os.Stat(installDir); err != nil {
		return nil, fmt.Errorf("cannot find the installation of Firefox. The option -d sets its directory: %w", err)
	} else if !info.IsDir() {
		return nil, fmt.Errorf("%s is not the directory of an installation of Firefox", installDir)
	}
	own, err := newOverlay(installDir, filepath.Join(distributionDirectory, policiesName), settings)
	if err != nil {
		return nil, err
	}
	result := []overlay{own}
	if _, err := os.Stat(filepath.Join(systemDirectory, policiesName)); err == nil {
		system, err := newOverlay(systemDirectory, policiesName, settings)
		if err != nil {
			return nil, err
		}
		result = append(result, system)
	}
	return result, nil
}

func newOverlay(directory, name string, settings map[string]any) (overlay, error) {
	path := filepath.Join(directory, name)
	content, err := sysutil.ReadRegularFile(path, maxPolicies)
	if err != nil {
		return overlay{}, err
	}
	if content, err = addSettings(content, settings); err != nil {
		return overlay{}, fmt.Errorf("cannot understand the existing policies in %s: %w", path, err)
	}
	return overlay{ipc.Bytes(directory), ipc.Bytes(name), content}, nil
}

func run(args []string) (int, error) {
	arguments, err := parseArguments(args)
	if err != nil {
		fmt.Fprint(os.Stderr, usage)
		return 2, err
	}
	if arguments.help {
		fmt.Print(usage)
		return 0, nil
	}
	installDir, err := filepath.Abs(arguments.installDir)
	if err != nil {
		return 1, err
	}
	p := plan{Command: ipc.Convert[ipc.Bytes](arguments.command), Root: security.IsRoot()}
	user, err := security.RealUser()
	if err != nil {
		return 1, err
	}
	if p.Owner, err = sandbox.OwnerOf(user, p.Root); err != nil {
		return 1, err
	}
	// The browser can read the new file. If the directory belongs to the user, a link in it must not lead to a file of root.
	err = p.Owner.Act(func() (err error) {
		p.Overlays, err = overlays(installDir, arguments.settings)
		return err
	})
	if err != nil {
		return 1, err
	}

	conn, file, err := ipc.Pair()
	if err != nil {
		return 1, err
	}
	defer conn.Close()
	cmd := reexec.Command(role)
	cmd.ExtraFiles = []*os.File{file}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	if !p.Root {
		sysutil.MapUser(cmd.SysProcAttr, security.User{}, user)
	}
	return start(cmd, func() error {
		file.Close()
		return conn.Send(p)
	})
}

// runInside is the main function of the process in the new namespaces.
func runInside() (int, error) {
	conn, err := ipc.Inherited()
	if err != nil {
		return 1, err
	}
	var p plan
	if _, err := conn.Receive(&p, 0); err != nil {
		return 1, err
	}
	conn.Close()
	directory, directoryErr := os.Getwd()
	for _, o := range p.Overlays {
		// Firefox can run as another user than the one to whom the files belong.
		files := map[string]netns.File{string(o.Name): {Content: o.Content, Mode: 0o644}}
		if err := netns.Overlay(string(o.Directory), files, !p.Root); err != nil {
			return 1, err
		}
	}
	if directoryErr == nil {
		// This process is possibly in a directory that is hidden behind an overlay now. If there is no access to the path, it is not.
		os.Chdir(directory)
	}
	command := ipc.Convert[string](p.Command)
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = p.Owner.Environment(os.Environ())
	cmd.SysProcAttr = new(syscall.SysProcAttr)
	p.Owner.SetIdentity(cmd.SysProcAttr, p.Root)
	return start(cmd, func() error { return nil })
}

// start runs a command until its end, and calls the function after the start. The result is its exit status.
func start(cmd *exec.Cmd, started func() error) (int, error) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The terminal sends the signals for its keys to the command as well, which decides what happens then.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGINT, unix.SIGQUIT, unix.SIGTERM, unix.SIGHUP)
	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("cannot start %s: %w", cmd.Args[0], sysutil.ExplainStartError(cmd, err))
	}
	if err := started(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return 1, err
	}
	go func() {
		for received := range signals {
			if received == unix.SIGTERM || received == unix.SIGHUP {
				cmd.Process.Signal(received)
			}
		}
	}()
	cmd.Wait() // The error is only another form of the status.
	status := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if status.Signaled() {
		return signalStatus + int(status.Signal()), nil
	}
	return status.ExitStatus(), nil
}
