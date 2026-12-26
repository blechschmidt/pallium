package tunnel

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/proxy"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	ssh = "ssh"
	// explanationLimit is the number of bytes of the output that explain why a running program has ended.
	explanationLimit = 512
)

// sshProxy is where ssh accepts connections as a SOCKS proxy. Only the programs of the hop can reach it.
var sshProxy = netip.MustParseAddrPort("127.0.0.1:1080")

// sshCommand returns the arguments with which ssh connects to a server and becomes a proxy. For most options, the first
// value counts.
func sshCommand(path string, hop *hops.SSH) []string {
	args := []string{
		path, "-N", "-D", sshProxy.String(),
		// The configuration of the user could make ssh ignore the option -D.
		"-o", "ClearAllForwardings=no",
		// ssh could otherwise use an existing connection of the host, which bypasses the previous hops.
		"-o", "ControlMaster=no", "-o", "ControlPath=none",
	}
	args = append(args, hop.Args...)
	return append(args, "--", hop.Destination)
}

// startSSH runs the program ssh, which sends the traffic of the next hop to a server. The server opens the connections.
func (c Config) startSSH(ctx context.Context, hop *hops.SSH, pool *network.Pool, cleanup *sysutil.Cleanup) (*Tunnel, error) {
	path, err := sysutil.LookupTool(ssh, c.Programs)
	if err != nil {
		return nil, err
	}
	user := c.currentAccount()
	if c.Root && hop.User != "" {
		if user, err = accountOf(hop.User); err != nil {
			return nil, err
		}
	}
	if err := c.replaceFiles(ctx, c.TrustedFiles); err != nil {
		return nil, err
	}
	output, file, err := sysutil.NewOutput(nil) // The user only sees messages about the setup, as long as nothing fails.
	if err != nil {
		return nil, err
	}
	defer file.Close()
	questions, err := c.answerQuestions(ctx, &user, output)
	if err != nil {
		return nil, err
	}
	defer questions.end()
	program, err := c.startProgram(ctx, ssh, netns.Program{
		Args: sshCommand(path, hop), Env: user.env, Dir: c.workingDirectory(user), User: user.user,
	}, output, file)
	if err != nil {
		return nil, err
	}
	program.advice = "It must not go into the background, see ForkAfterAuthentication in ssh_config(5)"
	file.Close() // Otherwise, the output would never end.
	cleanup.Add(program.Close)

	last, waited := time.Now(), time.Duration(0)
	err = awaitReady(ctx, program, programInterval, func() (bool, error) {
		now := time.Now()
		if !questions.isOpen() { // The user can take their time.
			waited += now.Sub(last)
		}
		last = now
		ready, err := network.HasListener(c.Set, nft.TCP, sshProxy.Port())
		if !ready && err == nil && waited > hop.Timeout {
			err = output.Describe(fmt.Sprintf("ssh has not connected to the server within %v", hop.Timeout))
		}
		return ready, err
	})
	if err != nil {
		return nil, err
	}
	if err := c.checkConnection(ssh); err != nil {
		return nil, err
	}
	if messages := output.Release(); !c.Quiet {
		os.Stderr.Write(messages)
	}
	output.Limit(explanationLimit)
	return c.startLocalProxy(ctx, program, sshProxy, pool, cleanup)
}

// checkConnection makes sure that a program, which is connected with its server, uses the network of the hop. If it has got
// the connection from a process outside, the session would bypass the previous hop. For ssh, this can happen if the user has
// a master connection with a jump host. The arguments of ssh have no effect on the additional process for this host.
func (c Config) checkConnection(program string) error {
	if c.Via == "" {
		return nil // The server knows the host anyway.
	}
	connected, err := c.programs().IsConnected()
	if err == nil && !connected {
		err = fmt.Errorf("%s uses a connection that does not go through %s, for example the master connection of another "+
			"process with a jump host. See ControlPath in ssh_config(5)", program, c.Via)
	}
	return err
}

// startLocalProxy sends the traffic of the next hop to a program of the hop, which is a SOCKS proxy without support for UDP.
func (c Config) startLocalProxy(
	ctx context.Context, program *hopProgram, address netip.AddrPort, pool *network.Pool, cleanup *sysutil.Cleanup,
) (*Tunnel, error) {
	cleanup.Add(func() error {
		c.awaitIdle(program, address.Port())
		return nil
	})
	relay := new(sysutil.Cleanup)
	cleanup.Add(relay.Run)
	t, err := c.startProxy(ctx, proxy.Server{Protocol: proxy.SOCKS5, Address: address, NoUDP: true}, "", pool, relay)
	if err != nil {
		return nil, err
	}
	select {
	case <-program.Done():
		return nil, program.Wait()
	default:
	}
	t.Relays = append(t.Relays, c.programs())
	c.watch(program, cleanup, relay.Run)
	return t, nil
}
