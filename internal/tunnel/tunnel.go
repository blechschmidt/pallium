// Package tunnel runs the hops of a chain. Each of them has a set of namespaces, which is connected with the previous hop.
// A tunnel leads from there to the server of the hop, and the traffic of the next hop leaves through it.
package tunnel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"time"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/supervisor"
	"github.com/blechschmidt/pallium/internal/sysutil"
	"github.com/blechschmidt/pallium/internal/wireguard"
)

// Config describes the place of a hop in the chain.
type Config struct {
	// Index is the number of the hop. It identifies the hop in messages.
	Index int
	// Via says for messages what the connections of the hop have to use, for example the previous hop. It is empty if any
	// way to the servers is fine.
	Via string
	// Set contains the namespaces of the hop, which are connected with the previous hop.
	Set *netns.Namespace
	// Uplink describes this connection.
	Uplink Uplink
	// Next is the name of the network interface that will lead to the next hop.
	Next string
	// Versions contains the IP versions that the system supports.
	Versions []network.Version
	// KillSwitch says that traffic is blocked instead of bypassing the hop if the hop does not work.
	KillSwitch bool
	// Root says whether the current process has root privileges on the host.
	Root bool
	// Quiet hides the output of programs and messages about problems.
	Quiet bool
	// Programs contains the paths of external programs from the global configuration.
	Programs map[string]string
	// User is the user who has started the session. The current process always sees itself as root.
	User security.User
	// TrustedFiles are the result of the function with the same name in the front end.
	TrustedFiles []File
	// Ask asks the user a question of a program. It is nil if this is not possible.
	Ask supervisor.Asker
	// Input is the standard input for scripts. It can be nil.
	Input *os.File
	// ChangeServers makes the next hop use other DNS servers than those in the [Tunnel]. A hop can call it at any time after its
	// start, for example when it has connected again.
	ChangeServers func(Servers)
}

// Uplink describes how the programs of a hop reach servers, either through the previous hop or through the host.
type Uplink struct {
	// Link leads there.
	Link network.Link
	// Provided contains the IP versions of the servers that can be reached. Available contains those of them for which there
	// is a route to the internet. The host may only reach its own network with the others.
	Provided, Available []network.Version
	// NoUDP says that only TCP works.
	NoUDP bool
	// DNS contains the DNS servers of the hop.
	DNS []netip.Addr
}

// Tunnel is a running hop.
type Tunnel struct {
	// Device is the name of the network interface in the namespaces of the hop that leads into the tunnel.
	Device string
	// MTU is the size of the largest packet that the interface accepts.
	MTU int
	// Reach describes what the next hop can reach through the tunnel. Without a kill switch, other traffic bypasses the hop,
	// see [network.Reach.Restricted].
	Reach network.Reach
	// NoUDP says that the next hop can only use TCP.
	NoUDP bool
	Servers
	// Resolver takes the place of these servers if it is valid. Only the programs of the hop can reach it, so there has to be
	// a relay. As the hop does not support UDP, it should also answer the queries that programs send to other servers.
	Resolver netip.AddrPort
	// Relays pass on the data of the next hop.
	Relays []network.Relay
}

// Servers says how the next hop looks up names by default.
type Servers struct {
	// DNS contains the addresses of the DNS servers.
	DNS []netip.Addr
	// ResolvConf is a file /etc/resolv.conf with further settings, such as search domains. It can be nil.
	ResolvConf []byte
}

// Programs returns the names of the external programs that hops use. Which ones are necessary depends on the profile.
func Programs() []string { return []string{openVPN, pppd, ssh, tor, tun2socks} }

// Reserved returns the networks that a hop uses itself or that are behind its tunnel, as far as this is known before its start.
// No link of the session must use them. The start of the hop reports the error if there is a problem with its configuration.
func Reserved(hop hops.Hop) []netip.Prefix {
	switch hop := hop.(type) {
	case *hops.OpenVPN:
		if content, err := os.ReadFile(hop.Config); err == nil {
			return openVPNServers(string(content))
		}
	case *hops.Tor:
		if !hop.DisableOnionSupport {
			return []netip.Prefix{onionNetwork} // Addresses in this network stand for onion services.
		}
	case *hops.WireGuard:
		if file, err := wireguard.ReadFile(hop.Config); err == nil {
			return file.Networks()
		}
	}
	return nil
}

// Start starts a hop. If the result is nil, there is no tunnel, because the hop only forwards traffic to the previous
// one. The pool provides the networks. The context applies only to the start.
func Start(ctx context.Context, hop hops.Hop, config Config, pool *network.Pool, cleanup *sysutil.Cleanup) (*Tunnel, error) {
	switch hop := hop.(type) {
	case *hops.Dummy:
		return nil, nil
	case *hops.OpenVPN:
		return config.startOpenVPN(ctx, hop, cleanup)
	case *hops.PPP:
		return config.startPPP(ctx, hop, cleanup)
	case *hops.Script:
		return config.startScript(ctx, hop, cleanup)
	case *hops.SOCKS:
		config.warnAboutLoopback(hop.Address.Addr())
		return config.startProxy(ctx, socksServer(hop), hop.Tun2socks, pool, cleanup)
	case *hops.HTTP:
		config.warnAboutLoopback(hop.Address.Addr())
		return config.startProxy(ctx, httpServer(hop), hop.Tun2socks, pool, cleanup)
	case *hops.SSH:
		return config.startSSH(ctx, hop, pool, cleanup)
	case *hops.Tor:
		return config.startTor(ctx, hop, pool, cleanup)
	case *hops.WireGuard:
		return config.startWireGuard(ctx, hop)
	}
	return nil, fmt.Errorf("the hop type %q does not have an implementation", hop.Type())
}

// warnAboutLoopback tells the user if the address of a proxy does not mean the host, but the namespaces of the hop.
func (c Config) warnAboutLoopback(address netip.Addr) {
	if address.IsLoopback() && !c.Quiet {
		slog.Warn("The proxy has a loopback address. A session cannot reach services that only listen at such an address of the "+
			"host.", "hop", c.Index, "address", address)
	}
}

// background is something that must not end before the session.
type background interface {
	Done() <-chan struct{}
	// Wait returns the reason for the end.
	Wait() error
}

// awaitReady waits until the function returns true, which it calls at regular intervals. The program must not end before.
func awaitReady(ctx context.Context, program background, interval time.Duration, isReady func() (bool, error)) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		ready, err := isReady()
		select {
		case <-program.Done(): // This can also be the reason for an error of the function.
			return program.Wait()
		default:
		}
		if ready || err != nil {
			return err
		}
		select {
		case <-program.Done():
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-ticker.C:
		}
	}
}

// output returns the writer for the output of programs. It is nil if the user does not want to see it.
func (c Config) output() io.Writer {
	if c.Quiet {
		return nil
	}
	return os.Stderr
}

// watch tells the user if something ends before the cleanup. It calls the function before that, unless it is nil.
func (c Config) watch(b background, cleanup *sysutil.Cleanup, ended func() error) {
	ending := make(chan struct{})
	cleanup.Add(func() error {
		close(ending)
		return nil
	})
	go func() {
		<-b.Done()
		select {
		case <-ending:
			return
		default:
		}
		if ended != nil {
			if err := ended(); err != nil {
				slog.Warn("Something has gone wrong after the end of a hop.", "hop", c.Index, "error", err)
			}
		}
		consequence := "The hop does not work any more, so its traffic is blocked."
		if !c.KillSwitch {
			consequence = "The hop does not work any more, so its traffic bypasses it."
		}
		slog.Error(consequence, "hop", c.Index, "reason", b.Wait())
	}()
}
