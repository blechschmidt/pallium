package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/terminal"
)

const (
	// scriptPrefix is the beginning of the names of all environment variables with properties of the hop.
	scriptPrefix = "PALLIUM_SCRIPT_"
	// interfaceTimeout limits how long programs that a script has left in the background can take to set up the network
	// interface.
	interfaceTimeout = time.Minute
	// settlingInterval is how long the settings of the interface must stay the same before they count as complete.
	settlingInterval = 250 * time.Millisecond
	// suspensionInterval is the time between two checks whether the user has stopped pallium.
	suspensionInterval = 100 * time.Millisecond
)

// scriptInterface is the network interface that a script has left behind, and the output of the program to which it belongs.
type scriptInterface struct {
	*network.Removal
	output *sysutil.Output
}

// Wait implements [sysutil.Background].
func (s scriptInterface) Wait() error { return s.output.Describe(s.Removal.Wait().Error()) }

// startScript runs a program that sets up a network interface. The program ends, but it can leave others in the background.
func (c Config) startScript(ctx context.Context, hop *hops.Script, cleanup *sysutil.Cleanup) (*Tunnel, error) {
	if err := c.protectHost(ctx); err != nil {
		return nil, err
	}
	// The programs that remain may have to find the server of a VPN again, although all routes lead to it.
	if err := c.Uplink.Link.KeepRoutes(c.Uplink.DNS...); err != nil {
		return nil, err
	}
	output, file, err := sysutil.NewOutput(c.output())
	if err != nil {
		return nil, err
	}
	defer file.Close()
	script, err := c.startProgram(ctx, filepath.Base(hop.Command[0]), netns.Program{
		Args: hop.Command, Env: scriptEnvironment(os.Environ(), hop), Dir: c.workingDirectory(account{}), Stdin: c.Input,
	}, output, file)
	if err != nil {
		return nil, err
	}
	defer script.Close()
	file.Close() // Otherwise, the output would never end.
	if !c.Quiet {
		output.Limit(explanationLimit) // The user has already seen everything.
	}
	if err := c.awaitScript(ctx, script); err != nil {
		return nil, err
	}

	device := network.End{Space: c.Set, Name: hop.Interface}
	reach, err := awaitInterface(ctx, device.Reach, c.Set.Programs)
	if errors.Is(err, errNotSetUp) {
		return nil, output.Describe(fmt.Sprintf("the script has not set up the network interface %s. If it uses another one, set the "+
			"property %q", hop.Interface, "interface"))
	}
	if err != nil {
		return nil, err
	}
	output.Release()
	output.Limit(explanationLimit)
	t, err := c.externalTunnel(hop.Interface, reach)
	if err != nil {
		return nil, err
	}
	// The script can have changed the file, or the servers of the previous hop are supposed to be used through the tunnel.
	t.Servers, err = c.serversIn(ctx, dns.ResolvConfPath, func(content []byte) Servers {
		return Servers{dns.ParseResolvConf(content), content}
	}, cleanup)
	if err != nil {
		return nil, err
	}
	removal, err := device.WatchRemoval()
	if err != nil {
		return nil, err
	}
	cleanup.Add(removal.Close)
	c.watch(scriptInterface{removal, output}, cleanup, nil)
	return t, nil
}

// scriptEnvironment adds the properties of the hop to an environment.
func scriptEnvironment(env []string, hop *hops.Script) []string {
	variables := []string{scriptPrefix + "INTERFACE=" + hop.Interface}
	for _, name := range slices.Sorted(maps.Keys(hop.Variables)) {
		variables = append(variables, scriptPrefix+strings.ToUpper(name)+"="+hop.Variables[name])
	}
	return sysutil.SetVariables(env, variables...)
}

// awaitScript waits until the script has ended, and returns an error if it has failed.
//
// If the user stops pallium in a terminal, this includes the script. The kernel would only do this if the script belonged to
// the same session of processes. The script would continue to read what the user enters in the shell.
func (c Config) awaitScript(ctx context.Context, script *hopProgram) error {
	var checks <-chan time.Time
	if c.Input != nil && terminal.IsTerminal(c.Input) {
		ticker := time.NewTicker(suspensionInterval)
		defer ticker.Stop()
		checks = ticker.C
	}
	for isStopped := false; ; {
		select {
		case <-script.Done():
			if status, err := script.Process.Wait(); err != nil || status != 0 {
				return script.Wait()
			}
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-checks:
			shouldStop := isSuspended(os.Getppid())
			if shouldStop == isStopped {
				continue
			}
			isStopped = shouldStop
			signal := syscall.SIGCONT
			if isStopped {
				signal = syscall.SIGSTOP
			}
			if err := script.Signal(signal); err != nil {
				return err
			}
		}
	}
}

// isSuspended says whether a process has been stopped by a signal.
func isSuspended(pid int) bool {
	content, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	// The state follows the name of the program, which can contain anything.
	return err == nil && bytes.HasPrefix(content[bytes.LastIndexByte(content, ')')+1:], []byte(" T"))
}

// errNotSetUp means that a script has not set up its network interface.
var errNotSetUp = errors.New("there is no usable network interface")

// awaitInterface waits until the network interface of a script can be used. The functions return its reach and the programs
// that are still running. As long as there are any, the interface can appear after the end of the script, and its addresses and
// routes follow one after another. The function then waits until nothing changes any more.
func awaitInterface(
	ctx context.Context, look func() (network.Reach, error), programs func() ([]int, error),
) (network.Reach, error) {
	deadline := time.Now().Add(interfaceTimeout)
	var last network.Reach
	for {
		running, err := programs() // before the look, because the last one can end after it has completed the interface
		if err != nil {
			return network.Reach{}, err
		}
		reach, err := look()
		if err != nil {
			return network.Reach{}, err
		}
		switch isUsable := len(reach.Versions) > 0; {
		case isUsable && (len(running) == 0 || reflect.DeepEqual(reach, last)):
			return reach, nil
		case !isUsable && (len(running) == 0 || time.Now().After(deadline)):
			return network.Reach{}, errNotSetUp
		}
		last = reach
		select {
		case <-ctx.Done():
			return network.Reach{}, context.Cause(ctx)
		case <-time.After(settlingInterval):
		}
	}
}
