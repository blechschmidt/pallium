package integration

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/dhcp"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/test/services"
)

// chainConfig describes the network of a session with one hop. The hop has a set of namespaces, and the programs of the
// session have another one.
type chainConfig struct {
	// Directory contains the state of all sessions on the host.
	Directory string
	// Name is the name of the interface on the host. If it is empty, pallium chooses it.
	Name              string
	Versions          []network.Version
	OutboundInterface string
	// Tunnel is the configuration of the hop, which is a WireGuard client. If it is nil, the hop does nothing, and the
	// traffic leaves the host with its own address.
	Tunnel *tunnelConfig
	Bridge *bridgeConfig
	// ResolvConf is the content of /etc/resolv.conf for the programs of the session. By default, it is that of the host.
	ResolvConf string
}

type tunnelConfig struct {
	// Server is the address of the WireGuard server, and File a configuration for wg-quick.
	Server netip.Addr
	File   string
}

type bridgeConfig struct {
	Name           string
	Routes         []netip.Prefix
	ReservedBypass bool
	Ethernet       *network.EthernetBridge
	DHCP           bool
	DNS            []netip.Addr
	// Dnsmasq is the program that serves as the DHCP server. By default, it is the installed one.
	Dnsmasq string
}

const dnsmasq = "/usr/sbin/dnsmasq"

// The names of the interfaces in the sets.
const (
	firstName    = "first"    // from the first set to the host
	nextName     = "next"     // from the first set to the second one
	previousName = "previous" // from the second set to the first one
	bridgeName   = "bridge"   // from the second set to the host
	tunnelName   = "tunnel"
)

var bothVersions = []network.Version{network.IPv4, network.IPv6}

// chain is the network of a running session.
type chain struct {
	host   *network.Host
	sets   [2]*netns.Namespace
	first  network.Link
	second network.Link
	bridge network.Link
	dhcp   *dhcp.Server
}

// setUpChain creates the network of a session with the steps that a supervisor has to carry out.
func setUpChain(ctx context.Context, space network.Space, config chainConfig, cleanup *sysutil.Cleanup) (*chain, error) {
	c := &chain{}
	var err error
	if c.host, err = network.OpenHost(ctx, space, config.Directory); err != nil {
		return nil, err
	}
	cleanup.Add(c.host.Close)
	for i := range c.sets {
		var set netns.Config
		if i == 1 && config.ResolvConf != "" {
			if set.EtcDir, err = sysutil.TempDir(config.Directory, cleanup); err != nil {
				return nil, err
			}
			set.Files = map[string][]byte{"/etc/resolv.conf": []byte(config.ResolvConf)}
		}
		if c.sets[i], err = netns.Create(ctx, set); err != nil {
			return nil, err
		}
		cleanup.Add(c.sets[i].Close)
	}

	pool := network.NewPool()
	c.first, err = c.host.Connect(ctx, network.FirstLink{
		Name: config.Name, Set: network.End{Space: c.sets[0], Name: firstName}, Versions: config.Versions,
		OutboundInterface: config.OutboundInterface,
	}, pool, cleanup)
	if err != nil {
		return nil, err
	}
	versions, filter := config.Versions, network.Filter{}
	if config.Tunnel == nil {
		err = c.first.AddRoutes(defaultRoutes(config.Versions)...)
	} else {
		versions, filter.KillSwitch = bothVersions, firstName
		err = c.startTunnel(ctx, *config.Tunnel)
	}
	if err != nil {
		return nil, err
	}

	c.second = network.Link{Outer: network.End{Space: c.sets[0], Name: nextName}, Inner: network.End{Space: c.sets[1], Name: previousName}}
	for _, version := range versions {
		prefix, err := pool.Take(version)
		if err != nil {
			return nil, err
		}
		c.second.Networks = append(c.second.Networks, prefix)
	}
	if err := network.Connect(c.second, filter); err != nil {
		return nil, err
	}
	if err := c.second.AddRoutes(defaultRoutes(versions)...); err != nil {
		return nil, err
	}
	if config.Bridge == nil {
		return c, nil
	}

	c.bridge, err = c.host.AddBridge(ctx, network.Bridge{
		Name: config.Bridge.Name, Set: network.End{Space: c.sets[1], Name: bridgeName}, Versions: versions,
		Routes: config.Bridge.Routes, ReservedBypass: config.Bridge.ReservedBypass, Ethernet: config.Bridge.Ethernet,
	}, pool, cleanup)
	if err != nil || !config.Bridge.DHCP {
		return c, err
	}
	c.dhcp, err = dhcp.Start(ctx, c.sets[1], dhcp.Config{
		Program: cmp.Or(config.Bridge.Dnsmasq, dnsmasq), Link: c.bridge, DNS: config.Bridge.DNS,
	}, cleanup)
	return c, err
}

func defaultRoutes(versions []network.Version) []netip.Prefix {
	var routes []netip.Prefix
	for _, version := range versions {
		routes = append(routes, network.DefaultRoute(version))
	}
	return routes
}

// startTunnel lets the first set use the internet only through a WireGuard server.
func (c *chain) startTunnel(ctx context.Context, config tunnelConfig) error {
	if err := c.first.AddRoutes(netip.PrefixFrom(config.Server, config.Server.BitLen())); err != nil {
		return err
	}
	stderr, write, err := os.Pipe()
	if err != nil {
		return err
	}
	defer stderr.Close()
	process, err := c.sets[0].Start(ctx, netns.Program{Env: os.Environ(), Stdout: write, Stderr: write, Args: []string{"sh", "-ec", `
		ip link add ` + tunnelName + ` type wireguard
		wg-quick strip "$1" | wg setconf ` + tunnelName + ` /dev/stdin
		for address in $(sed -n 's/^Address = //p' "$1" | tr -d ,); do ip address add "$address" dev ` + tunnelName + `; done
		ip link set ` + tunnelName + ` up
		ip -4 route add default dev ` + tunnelName + `
		ip -6 route add default dev ` + tunnelName, "sh", config.File,
	}})
	write.Close()
	if err != nil {
		return err
	}
	defer process.Close()
	output, _ := io.ReadAll(stderr)
	if status, err := process.Wait(); err != nil || status.ExitStatus() != 0 {
		return fmt.Errorf("cannot start the tunnel: status %v, %v\n%s", status, err, output)
	}
	return nil
}

// startChain starts a session, which ends at the end of the test or when the returned function is called.
func startChain(t *testing.T, h host, config chainConfig) (c *chain, end func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), waitTime)
	defer cancel()
	cleanup := &sysutil.Cleanup{}
	end = func() {
		t.Helper()
		if err := cleanup.Run(); err != nil {
			t.Errorf("cannot end the session: %v", err)
		}
	}
	t.Cleanup(end)
	c, err := setUpChain(ctx, h, config, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	return c, end
}

// expectChainError checks that a session cannot start for the given reason.
func expectChainError(t *testing.T, h host, config chainConfig, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), waitTime)
	defer cancel()
	cleanup := &sysutil.Cleanup{}
	_, err := setUpChain(ctx, h, config, cleanup)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("got the error %v, want %q", err, want)
	}
	if err := cleanup.Run(); err != nil {
		t.Errorf("cannot clean up: %v", err)
	}
}

// tunnelThrough returns the configuration of a hop that uses the WireGuard server of the lab.
func tunnelThrough(lab *services.Lab) *tunnelConfig {
	return &tunnelConfig{lab.WireGuard.IPv4, lab.WireGuard.ConfigFile}
}

// chainRole is a session in a process of its own, which a test can kill.
const chainRole = "test-chain"

func init() {
	reexec.Register(chainRole, func(args []string) int {
		var config chainConfig
		err := json.Unmarshal([]byte(args[0]), &config)
		var cleanup sysutil.Cleanup
		var c *chain
		if err == nil {
			c, err = setUpChain(context.Background(), network.Current, config, &cleanup)
		}
		if err == nil {
			fmt.Println(c.sets[0].PID())
			io.Copy(io.Discard, os.Stdin) // The test closes the pipe, at the latest when it ends.
		}
		if err := errors.Join(err, cleanup.Run()); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 1
		}
		return 0
	})
}

// chainCommand returns the program that starts a session in a process of its own, and its arguments.
func chainCommand(t *testing.T, config chainConfig) (string, []string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return executable, []string{"internal", chainRole, string(encoded)}
}

// chainProcess is a session in a process of its own.
type chainProcess struct {
	cmd *exec.Cmd
	// first is the process ID of the init process in the first set.
	first int
}

// startChainProcess starts a session in a process of its own on the client of a lab.
func startChainProcess(t *testing.T, lab *services.Lab, config chainConfig) chainProcess {
	t.Helper()
	executable, arguments := chainCommand(t, config)
	cmd := lab.Client.Command(context.WithoutCancel(t.Context()), executable, arguments...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		cmd.Wait()
	})
	process := chainProcess{cmd: cmd}
	if _, err := fmt.Fscanln(stdout, &process.first); err != nil {
		t.Fatalf("the session has not started: %v", err)
	}
	return process
}

// kill ends a session without giving it the chance to clean up.
func (p chainProcess) kill(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	p.cmd.Wait()
}
