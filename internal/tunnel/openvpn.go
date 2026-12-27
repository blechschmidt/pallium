package tunnel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	openVPN = "openvpn"
	// openVPNFarewell limits how long openvpn can take to tell the server about its end. The option explicit-exit-notify contains
	// the number of messages, and there is one per second. Without it, openvpn ends immediately.
	openVPNFarewell = 3 * time.Second
	// emptyScript is a program that does nothing.
	emptyScript = "/bin/sh -c :"
)

// openVPNClient is openvpn together with its control connection, which often knows the reason for its end.
type openVPNClient struct {
	*hopProgram
	control *openVPNControl
}

// Wait implements [sysutil.Background].
func (o openVPNClient) Wait() error {
	err := o.hopProgram.Wait()
	if problem := o.control.lastProblem(); problem != nil {
		return problem
	}
	return err
}

// end ends openvpn. The loss of its control connection would be a second signal, after which it does not wait any more.
func (o openVPNClient) end() error {
	err := o.Signal(syscall.SIGTERM)
	select {
	case <-o.Done():
	case <-time.After(openVPNFarewell):
	}
	return errors.Join(err, o.Close(), o.control.close())
}

// openVPNCommand returns the arguments of openvpn, which connects to the given Unix socket and is controlled from there. If
// an option occurs more than once, the last one counts, including those in the configuration file.
//
// Since version 2.7, openvpn only reports all DNS servers if there is a script for the new network interface. Otherwise, it
// expects another script to change the file /etc/resolv.conf or a service.
func openVPNCommand(path string, hop *hops.OpenVPN, control string, permitsScript bool) []string {
	args := []string{
		path,
		"--script-security", "2", // By default, openvpn fails if the file contains a script. The file can forbid all scripts.
		"--config", hop.Config,
		"--mark", strconv.Itoa(network.BypassMark), // Otherwise, a connection to another server could use the tunnel to the last one.
		"--management", control, "unix", "--management-client", "--management-hold", "--management-up-down",
		"--management-query-passwords",
	}
	if hop.Username != nil || hop.Password != nil {
		args = append(args, "--auth-user-pass") // openvpn asks for them.
	}
	if permitsScript {
		args = append(args, "--up", emptyScript)
	}
	return args
}

// startOpenVPN runs openvpn, which sets up a network interface and its routes according to a configuration file and the
// settings of the server.
func (c Config) startOpenVPN(ctx context.Context, hop *hops.OpenVPN, cleanup *sysutil.Cleanup) (*Tunnel, error) {
	path, err := sysutil.LookupTool(cmp.Or(hop.Program, openVPN), c.Programs)
	if err != nil {
		return nil, err
	}
	permitsScript, err := c.prepareOpenVPN(ctx, hop)
	if err != nil {
		return nil, err
	}
	output, file, err := sysutil.NewOutput(c.output())
	if err != nil {
		return nil, err
	}
	defer file.Close()
	setup, cancel := context.WithCancel(ctx) // Later, the terminal belongs to the programs of the user.
	defer cancel()
	control, socket, err := c.controlOpenVPN(setup, hop, output)
	if err != nil {
		return nil, err
	}
	cleanup.Add(control.close)
	program, err := c.startProgram(ctx, openVPN, netns.Program{
		Args: openVPNCommand(path, hop, socket, permitsScript), Env: os.Environ(), Dir: c.workingDirectory(account{}),
	}, output, file)
	if err != nil {
		return nil, err
	}
	program.advice = "It must not go into the background, see --daemon in openvpn(8)"
	client := openVPNClient{program, control}
	file.Close() // Otherwise, the output would never end.
	cleanup.Add(client.end)
	if !c.Quiet {
		output.Limit(explanationLimit) // The user has already seen everything.
	}

	var environment []string
	var device network.End
	var reach network.Reach
	stopwatch := newStopwatch()
	err = sysutil.AwaitReady(ctx, client, programInterval, func() (_ bool, err error) {
		waited := stopwatch.read(control.asking.Load())
		if environment, err = control.tunnel(); err != nil {
			return false, err
		}
		problem := "openvpn has not connected to the server"
		if environment != nil {
			device = network.End{Space: c.Set, Name: findVariable(environment, "dev")}
			if reach, err = device.Reach(); err != nil || len(reach.Versions) > 0 {
				return true, err
			}
			problem = fmt.Sprintf("openvpn is connected with the server, but its network interface %s has not got an address", device.Name)
		}
		if waited <= hop.Timeout {
			return false, nil
		}
		problem = fmt.Sprintf("%s within %v", problem, hop.Timeout)
		if reason := control.problem(); reason != nil {
			return false, fmt.Errorf("%s: %w", problem, reason)
		}
		return false, output.Describe(problem)
	})
	if err != nil {
		return nil, err
	}
	output.Release()
	output.Limit(explanationLimit)
	t, err := c.externalTunnel(device.Name, reach)
	if err != nil {
		return nil, err
	}
	findServers := func(ctx context.Context) (Servers, error) {
		environment, _ := control.tunnel()
		servers := dns.ParseOpenVPNOptions(environment)
		if len(servers) == 0 {
			servers, err := c.addedServers(ctx) // A script in the configuration file can have changed them.
			return Servers{DNS: servers}, err
		}
		return Servers{DNS: servers}, nil
	}
	if t.Servers, err = findServers(ctx); err != nil {
		return nil, err
	}
	go c.followServers(t.Servers, control.awaitConnection, findServers)
	c.watch(client, cleanup, nil)
	return t, nil
}

// prepareOpenVPN prepares the files in the namespaces for openvpn, and says whether the configuration permits a script for the
// new network interface.
func (c Config) prepareOpenVPN(ctx context.Context, hop *hops.OpenVPN) (permitsScript bool, err error) {
	content, err := os.ReadFile(hop.Config)
	if err != nil {
		return false, fmt.Errorf("cannot read the OpenVPN configuration: %w", err)
	}
	if c.Uplink.NoUDP && requiresUDP(string(content)) {
		return false, errors.New("the OpenVPN configuration uses UDP, which the previous hops do not support. If the server also " +
			"supports TCP, set the option \"proto tcp\"")
	}
	setup := openVPNSetup{root: c.Root, hasCredentials: hop.Username != nil || hop.Password != nil}
	adapted, changed := setup.adapt(string(content))
	if changed {
		path, err := filepath.Abs(hop.Config)
		if err != nil {
			return false, err
		}
		if err := c.replaceFiles(ctx, []File{{ipc.Bytes(path), []byte(adapted)}}); err != nil {
			return false, err
		}
	}
	if err := c.protectHost(ctx); err != nil {
		return false, err
	}
	// If openvpn keeps its network interface during an interruption, the routes remain. It then has to find the server again.
	return permitsUpScript(adapted), c.Uplink.Link.KeepRoutes(c.Uplink.DNS...)
}

// findVariable returns the value of an environment variable, or an empty string.
func findVariable(environment []string, name string) string {
	for _, variable := range environment {
		if value, ok := strings.CutPrefix(variable, name+"="); ok {
			return value
		}
	}
	return ""
}
