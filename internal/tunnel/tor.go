package tunnel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	tor = "tor"
	// controlFD is the first of the files that Tor gets in addition to the standard ones.
	controlFD = 3
	// torInterval is the time between two questions whether Tor can connect to servers.
	torInterval = 100 * time.Millisecond
	// torPatience is how long Tor can wait until the last relay permits more data. This takes longer than in the case of a
	// direct connection, because three relays are on the way.
	torPatience = 5 * time.Second
	// torSettling is the time that the relays have to pass on the last data. When Tor ends, they discard what is still in
	// their queues. They do not confirm the data, but usually need much less time than this.
	torSettling = time.Second
)

// The addresses at which Tor accepts connections as a SOCKS proxy, and DNS queries over UDP. Only the programs of the hop can
// reach them.
var (
	torProxy    = netip.MustParseAddrPort("127.0.0.1:9050")
	torResolver = netip.MustParseAddrPort("127.0.0.1:9053")
)

// onionNetwork contains the addresses that stand for .onion names, which have no address.
var onionNetwork = netip.MustParsePrefix("10.123.0.0/16")

// errTorTimeout is the reason why pallium does not wait for Tor any longer.
var errTorTimeout = errors.New("Tor takes too long")

// torCommand returns the arguments with which Tor becomes a proxy. If an option occurs more than once, the last value counts.
// The networks are those for .onion names.
func torCommand(path, directory string, hop *hops.Tor, onion []netip.Prefix) []string {
	args := []string{
		path, "--ignore-missing-torrc", "-f", "/proc/self/doesnotexist", // The usual file is for the Tor of the system.
		"--DataDirectory", directory, "--SocksPort", torProxy.String(), "--__OwningControllerFD", strconv.Itoa(controlFD),
	}
	if !hop.DisableBuiltinDNS {
		args = append(args, "--DNSPort", torResolver.String())
	}
	if !hop.DisableOnionSupport {
		args = append(args, "--AutomapHostsOnResolve", "1")
		for _, prefix := range onion {
			if network.VersionOf(prefix.Addr()) == network.IPv6 {
				args = append(args, "--VirtualAddrNetworkIPv6", fmt.Sprintf("[%s]/%d", prefix.Addr(), prefix.Bits()))
			} else {
				args = append(args, "--VirtualAddrNetworkIPv4", prefix.String())
			}
		}
	}
	args = append(args, hop.Args...)
	return append(args, "--Log", "notice stderr")
}

// startTor runs Tor, which sends the traffic of the next hop through the Tor network.
func (c Config) startTor(ctx context.Context, hop *hops.Tor, pool *network.Pool, cleanup *sysutil.Cleanup) (*Tunnel, error) {
	path, err := sysutil.LookupTool(cmp.Or(hop.Program, tor), c.Programs)
	if err != nil {
		return nil, err
	}
	user := c.currentAccount()
	switch {
	case c.Root && hop.User != "":
		if user, err = accountOf(hop.User); err != nil {
			return nil, err
		}
	case c.Root:
		user = nobody()
	}
	onion := Reserved(hop)
	if len(onion) > 0 && slices.Contains(c.Versions, network.IPv6) {
		// By default, Tor uses link-local addresses, to which programs cannot connect.
		prefix, err := pool.Take(network.IPv6)
		if err != nil {
			return nil, err
		}
		onion = append(onion, prefix)
	}
	directory, err := c.privateDirectory(ctx, user)
	if err != nil {
		return nil, err
	}
	control, controlFile, err := newTorControl()
	if err != nil {
		return nil, err
	}
	defer controlFile.Close()
	cleanup.Add(control.close)
	output, outputFile, err := sysutil.NewOutput(c.output()) // It shows the user that Tor makes progress.
	if err != nil {
		return nil, err
	}
	defer outputFile.Close()
	program, err := c.startProgram(ctx, tor, netns.Program{
		Args: torCommand(path, directory, hop, onion), Env: user.env, Dir: c.workingDirectory(user), User: user.user,
		ExtraFiles: []*os.File{controlFile},
	}, output, outputFile)
	if c.Root && errors.Is(err, fs.ErrPermission) { // for example because it is in the home directory of another user
		return nil, fmt.Errorf("%w. The user %s needs access to this program", err, cmp.Or(hop.User, "nobody"))
	}
	if err != nil {
		return nil, err
	}
	// Otherwise, neither the connection nor the output would end together with Tor.
	controlFile.Close()
	outputFile.Close()
	cleanup.Add(program.Close)
	if !c.Quiet {
		output.Limit(explanationLimit) // The user has already seen everything.
	}
	err = c.awaitCircuit(ctx, program, control, hop)
	if errors.Is(err, errTorTimeout) {
		return nil, output.Describe(fmt.Sprintf("Tor has not connected to its network within %v", hop.Timeout))
	}
	if err != nil {
		return nil, err
	}
	output.Release()
	output.Limit(explanationLimit)
	program.patience, program.settling = torPatience, torSettling
	t, err := c.startLocalProxy(ctx, program, torProxy, pool, cleanup)
	if err != nil {
		return nil, err
	}
	if !hop.DisableBuiltinDNS {
		t.Resolver = torResolver
	}
	return t, nil
}

// awaitCircuit waits until Tor can connect to servers. If this takes too long, Tor starts again with other relays.
func (c Config) awaitCircuit(ctx context.Context, program sysutil.Background, control *torControl, hop *hops.Tor) error {
	ctx, cancel := context.WithTimeoutCause(ctx, hop.Timeout, errTorTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, control.interrupt)()
	attempt := time.Now()
	return sysutil.AwaitReady(ctx, program, torInterval, func() (bool, error) {
		ready, err := control.hasCircuit()
		if !ready && err == nil && time.Since(attempt) > hop.CircuitBuildTimeout {
			slog.Debug("Tor starts again, because it could not connect to its network in time", "hop", c.Index)
			attempt, err = time.Now(), control.reset()
		}
		if ctx.Err() != nil || errors.Is(err, errControlEnded) {
			return false, nil // AwaitReady finds out the reason.
		}
		return ready, err
	})
}
