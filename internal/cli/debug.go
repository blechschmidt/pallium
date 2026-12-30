package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/extra/licensing"
	"github.com/blechschmidt/pallium/internal/bundle"
	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/gui"
	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/session"
	"github.com/blechschmidt/pallium/internal/slirp"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/terminal"
	"github.com/blechschmidt/pallium/internal/tunnel"
)

// externalPrograms contains the programs that pallium needs for some of its features.
var externalPrograms = slices.Concat(slirp.Tools(), tunnel.Programs(), []string{gvisor.Program, gui.Program})

// namespaceSettings are files that limit the use of user namespaces. Most systems have only some of them.
var namespaceSettings = []string{
	"user/max_user_namespaces", "user/max_net_namespaces", "kernel/unprivileged_userns_clone",
	"kernel/apparmor_restrict_unprivileged_userns",
}

func licensesCommand() command {
	return command{
		name: "licenses", help: "Show software licenses.",
		run: func(p *process) (int, error) {
			for _, license := range licensing.All() {
				_, err := fmt.Fprintf(p.stdout, "=== BEGIN %[1]s ===\n\n%[2]s\n\n=== END %[1]s ===\n", license.Name, strings.TrimRight(license.Text, "\n"))
				if err != nil {
					return 0, err
				}
			}
			return 0, nil
		},
	}
}

func debugCommand() command {
	var interactive bool
	return command{
		name: "debug", help: "Debug pallium. Functionality for pallium developers.",
		options: []option{
			flag("", "pyshell", "Open a console with diagnostic commands.", &interactive),
		},
		handlesSignals: true,
		run: func(p *process) (int, error) {
			if interactive {
				return p.console()
			}
			defer p.endOnInterrupt()()
			return 0, p.describeSystem(nil)
		},
	}
}

// consoleCommand is a command of the console that "pallium debug --pyshell" opens.
type consoleCommand struct {
	name, arguments, help string
	// required and optional are the possible numbers of arguments.
	required, optional int
	run                func(p *process, args []string) error
}

func consoleCommands() []consoleCommand {
	return []consoleCommand{
		{name: "system", help: "Describe the system and everything that runs, like \"pallium debug\".", run: (*process).describeSystem},
		{name: "profiles", help: "List all profiles, and the mistakes in them.", run: (*process).checkProfiles},
		{
			name: "profile", arguments: "<config>", help: "Show how pallium interprets a profile. Secrets are hidden.",
			required: 1, run: (*process).describeProfile,
		},
		{
			name: "session", arguments: "<config> [<index>]", help: "Show the processes and namespaces of a session.",
			required: 1, optional: 1, run: (*process).describeSession,
		},
		{
			name: "capture", arguments: "<config> [<directory>]", help: "Run a profile and record the packets on all of its links in files for tcpdump or Wireshark.",
			required: 1, optional: 1, run: (*process).capture,
		},
	}
}

var errConsole = errors.New("unknown command, or wrong number of arguments; \"help\" shows all commands")

// console runs the commands that the user enters. The result is that of the last one.
func (p *process) console() (int, error) {
	interactive := terminal.IsTerminal(os.Stdin)
	if interactive {
		fmt.Fprintln(p.stdout, "This is the diagnostic console of pallium. \"help\" shows all commands, and Ctrl+D ends it.")
	}
	var last error
	for {
		if interactive {
			fmt.Fprint(p.stdout, "pallium> ")
		}
		stop := p.endOnInterrupt()
		line, err := readLine(os.Stdin)
		stop()
		if err == io.EOF {
			if interactive {
				fmt.Fprintln(p.stdout)
			}
			if last != nil && !interactive {
				return exitFailure, nil // The error has already been shown.
			}
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		if words[0] == "exit" {
			return 0, nil
		}
		if last = p.runInConsole(words[0], words[1:]); last != nil {
			printError(p.stderr, last)
		}
	}
}

func (p *process) runInConsole(name string, args []string) error {
	commands := consoleCommands()
	if name == "help" && len(args) == 0 {
		rows := [][]string{{"COMMAND", "EXPLANATION"}}
		for _, c := range commands {
			rows = append(rows, []string{strings.TrimSpace(c.name + " " + c.arguments), c.help})
		}
		rows = append(rows, []string{"help", "Show all commands."}, []string{"exit", "Leave the console."})
		_, err := fmt.Fprint(p.stdout, formatTable(rows))
		return err
	}
	i := slices.IndexFunc(commands, func(c consoleCommand) bool { return c.name == name })
	if i < 0 || len(args) < commands[i].required || len(args) > commands[i].required+commands[i].optional {
		return errConsole
	}
	return commands[i].run(p, args)
}

// readLine reads a single line. It does not read more than that, because the rest of the input can be for a program that
// the console starts.
func readLine(r io.Reader) (string, error) {
	var line []byte
	character := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, character); err == io.EOF && len(line) > 0 {
			return string(line), nil
		} else if err != nil {
			return "", err
		}
		if character[0] == '\n' {
			return string(line), nil
		}
		line = append(line, character[0])
	}
}

// describeSystem shows everything that helps to find the reason of a problem on another system.
func (p *process) describeSystem([]string) error {
	rows := [][]string{{"PROPERTY", "VALUE"}}
	add := func(name, value string, err error) {
		if err != nil {
			value = "error: " + strings.ReplaceAll(err.Error(), "\n", " ")
		}
		rows = append(rows, []string{name, value})
	}
	add("version", version(), nil)
	var system unix.Utsname
	err := unix.Uname(&system)
	add("kernel", unix.ByteSliceToString(system.Sysname[:])+" "+unix.ByteSliceToString(system.Release[:])+" "+
		unix.ByteSliceToString(system.Machine[:]), err)
	add("user ID", strconv.Itoa(os.Getuid()), nil)
	add("profiles", p.dirs.Profiles(), nil)
	runtimeDir, err := p.dirs.Runtime()
	add("runtime directory", runtimeDir, err)
	global, err := config.LoadGlobal()
	add("global configuration", fmt.Sprintf("replaces %d programs", len(global.Programs)), err)
	add("IP versions", strings.Trim(fmt.Sprint(network.Versions()), "[]"), nil)
	for _, name := range namespaceSettings {
		value, err := os.ReadFile(filepath.Join("/proc/sys", name))
		if !errors.Is(err, fs.ErrNotExist) {
			add(strings.ReplaceAll(name, "/", "."), strings.TrimSpace(string(value)), err)
		}
	}
	for _, name := range externalPrograms {
		if _, replaced := global.Programs[name]; !replaced {
			if program := bundle.Find(name); program != nil {
				add(name, "part of pallium, in "+program.Directory(p.dirs.Cache())+" as soon as a session needs it", nil)
				continue
			}
		}
		path, err := sysutil.LookupTool(name, global.Programs)
		if _, replaced := global.Programs[name]; !replaced && errors.Is(err, exec.ErrNotFound) {
			path, err = "not installed", nil // This is only a problem for profiles that need the program.
		}
		add(name, path, err)
	}
	sessions, err := session.All(context.Background(), p.dirs)
	if err != nil || len(sessions) == 0 {
		add("sessions", "none", err)
	}
	for _, s := range sessions {
		add("session", fmt.Sprintf("%s, index %d, supervisor %d", p.profileName(s.Location()), s.Index(), s.PID()), nil)
	}
	_, err = fmt.Fprint(p.stdout, formatTable(rows))
	return err
}

// profileName returns the name of a profile as the user would enter it.
func (p *process) profileName(location string) string {
	path, isFile := strings.CutPrefix(location, config.FileLocation(""))
	if !isFile {
		return "(without a file)"
	}
	return p.dirs.ProfileName(path)
}

// version describes the program itself. The version contains the time and the hash of the commit if there is no other one.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	return fmt.Sprintf("%s, %s %s/%s", cmp.Or(info.Main.Version, "unknown"), info.GoVersion, runtime.GOOS, runtime.GOARCH)
}

func (p *process) checkProfiles([]string) error {
	profiles, err := session.Profiles(context.Background(), p.dirs)
	if err != nil {
		return err
	}
	rows := [][]string{{"PROFILE", "SESSIONS", "MISTAKES"}}
	for _, profile := range profiles {
		mistakes := "none"
		if _, err := config.Load(profile.Path); err != nil {
			mistakes = strings.ReplaceAll(err.Error(), "\n", " ")
		}
		rows = append(rows, []string{profile.Name, joinNumbers(profile.Sessions), mistakes})
	}
	_, err = fmt.Fprint(p.stdout, formatTable(rows))
	return err
}

func (p *process) describeProfile(args []string) error {
	profile, err := p.loadProfile(args[0], false)
	if err != nil {
		return err
	}
	var b strings.Builder
	describe(&b, "", reflect.ValueOf(profile.Config))
	_, err = fmt.Fprint(p.stdout, b.String())
	return err
}

// describe writes a line for every part of a value. Texts that can be secret are hidden.
func describe(b *strings.Builder, name string, v reflect.Value) {
	if text, ok := v.Interface().(fmt.Stringer); ok && v.Kind() != reflect.Pointer {
		fmt.Fprintf(b, "%s: %v\n", name, text)
		return
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			fmt.Fprintf(b, "%s: none\n", name)
			return
		}
		if hop, ok := v.Interface().(hops.Hop); ok && v.Kind() == reflect.Interface {
			fmt.Fprintf(b, "%s: %s\n", name, hop.Type())
		}
		describe(b, name, v.Elem())
	case reflect.Struct:
		for field, value := range v.Fields() {
			if field.Anonymous {
				describe(b, name, value)
			} else {
				describe(b, strings.TrimPrefix(name+"."+field.Name, "."), value)
			}
		}
	case reflect.Slice:
		switch {
		case v.Len() == 0:
			fmt.Fprintf(b, "%s: %s\n", name, map[bool]string{true: "default", false: "none"}[v.IsNil()])
		case strings.HasSuffix(name, ".Command"): // The arguments of programs can contain passwords.
			fmt.Fprintf(b, "%s: %q, hidden arguments: %d\n", name, v.Index(0), v.Len()-1)
		case strings.HasSuffix(name, ".Args"):
			fmt.Fprintf(b, "%s: hidden arguments: %d\n", name, v.Len())
		default:
			for i := range v.Len() {
				describe(b, fmt.Sprintf("%s[%d]", name, i), v.Index(i))
			}
		}
	case reflect.Map: // The variables of a script can contain passwords.
		names := make([]string, 0, v.Len())
		for _, key := range v.MapKeys() {
			names = append(names, key.String())
		}
		slices.Sort(names)
		fmt.Fprintf(b, "%s: %q with hidden values\n", name, names)
	case reflect.String:
		if v.Len() > 0 && strings.HasSuffix(name, "Password") {
			fmt.Fprintf(b, "%s: hidden\n", name)
		} else {
			fmt.Fprintf(b, "%s: %q\n", name, v)
		}
	default:
		fmt.Fprintf(b, "%s: %v\n", name, v)
	}
}

func (p *process) describeSession(args []string) error {
	index := 0
	if len(args) > 1 {
		var err error
		if index, err = strconv.Atoi(args[1]); err != nil {
			return errConsole
		}
	}
	location, err := p.dirs.ProfileLocation(args[0])
	if err != nil {
		return err
	}
	s, err := session.Find(context.Background(), p.dirs, location, index)
	if err != nil {
		return p.explainMissing(err, args[0])
	}
	rows := [][]string{{"HOP", "INIT PROCESS", "NETWORK NAMESPACE", "CHANGES TO /ETC"}}
	for i, hop := range s.Hops() {
		rows = append(rows, []string{strconv.Itoa(i), strconv.Itoa(hop.InitPID), hop.NetworkNamespace, hop.EtcDir})
	}
	_, err = fmt.Fprintf(p.stdout, "The supervisor has the process ID %d.\n%s", s.PID(), formatTable(rows))
	return err
}

// capture runs the command of a profile in a new session and records its packets.
func (p *process) capture(args []string) error {
	profile, err := p.loadProfile(args[0], false)
	if err != nil {
		return err
	}
	var directory string
	if len(args) > 1 {
		directory = args[1]
		err = os.MkdirAll(directory, 0o700)
	} else {
		directory, err = os.MkdirTemp("", "pallium-debug-")
	}
	if err != nil {
		return err
	}
	status, err := p.execute(execution{
		command: profile.Config.Run.Command, hop: lastHop,
		open: p.startSession(profile, session.Options{Another: true, CaptureDir: directory}),
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(p.stdout, "The command has ended with the exit status %d. The packets are in %s.\n", status, directory)
	return err
}
