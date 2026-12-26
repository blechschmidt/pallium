package slirp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/netstack"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// startTimeout limits how long a program needs to start.
	startTimeout = 30 * time.Second
	// finishTimeout limits how long a program still passes on data at the end.
	finishTimeout = 10 * time.Second
	// stopGrace is the time that a program has to end.
	stopGrace = 2 * time.Second
	// readyFD is the file to which a program writes a byte as soon as it is ready.
	readyFD = 3

	// deviceName is the name of the TAP device, and nextName that of the interface that leads to the set of the session.
	deviceName = "tap0"
	nextName   = "next"
)

// The programs use fixed networks. The following addresses are those of the TAP device, of the gateway, and of the DNS
// server that the programs offer.
var toolNetworks = map[network.Version]struct {
	device       netip.Prefix
	gateway, dns netip.Addr
}{
	network.IPv4: {netip.MustParsePrefix("10.0.2.100/24"), netip.MustParseAddr("10.0.2.2"), netip.MustParseAddr("10.0.2.3")},
	network.IPv6: {netip.MustParsePrefix("fd00::100/64"), netip.MustParseAddr("fd00::2"), netip.MustParseAddr("fd00::3")},
}

// tool describes an external network stack.
type tool struct {
	name string
	// readsResolvConf says whether the program finds the DNS server itself, so it has to be in the file resolv.conf of the
	// host. Other programs get its address as an argument, but they do not support link-local ones.
	readsResolvConf bool
	// acceptsFirst says whether the program accepts a connection before the server has done so. In this case, it already
	// keeps data for a server to which it is not connected yet.
	acceptsFirst bool
	// arguments returns the arguments for a TAP device in the given network namespace. If the DNS server is valid, the
	// program forwards queries to it.
	arguments func(namespace string, server netip.Addr) []string
}

// tools contains all external network stacks, starting with the preferred one.
var tools = []tool{
	{name: "slirpnetstack", acceptsFirst: true, arguments: slirpnetstackArguments},
	{name: "slirp4netns", readsResolvConf: true, arguments: slirp4netnsArguments},
}

// Tools returns the names of the external programs.
func Tools() []string {
	names := make([]string, len(tools))
	for i, tool := range tools {
		names[i] = tool.name
	}
	return names
}

// selectTool returns the external program that the backend stands for, and its path. If it is the embedded network stack,
// there is none.
func selectTool(backend config.SlirpBackend, programs map[string]string) (*tool, string, error) {
	if backend == config.SlirpEmbedded {
		return nil, "", nil
	}
	var errs []error
	for _, tool := range tools {
		if backend != config.SlirpExternal && string(backend) != tool.name {
			continue
		}
		path, err := sysutil.LookupTool(tool.name, programs)
		if err == nil {
			return &tool, path, nil
		}
		errs = append(errs, err)
	}
	return nil, "", errors.Join(errs...)
}

func slirpnetstackArguments(namespace string, server netip.Addr) []string {
	arguments := []string{
		"-quiet", "-interface", deviceName, "-netns", namespace, "-ready-file", fmt.Sprintf("/proc/self/fd/%d", readyFD),
	}
	for _, protocol := range []string{"tcp", "udp"} {
		rule := func(network netip.Prefix) string {
			return fmt.Sprintf("%s://%s:0-65535", protocol, formatNetwork(network))
		}
		for _, network := range netstack.Unavailable() {
			if !network.Addr().Is4In6() { // The program does not understand this notation.
				arguments = append(arguments, "-deny", rule(network))
			}
		}
		for _, version := range []network.Version{network.IPv4, network.IPv6} {
			arguments = append(arguments, "-allow", rule(network.DefaultRoute(version)))
		}
		if server.IsValid() {
			own := netip.AddrPortFrom(toolNetworks[network.VersionOf(server)].dns, dnsPort)
			arguments = append(arguments, "-R", fmt.Sprintf("%s://%s:%s", protocol, own, netip.AddrPortFrom(server, dnsPort)))
		}
	}
	return arguments
}

// formatNetwork returns a network in the format of slirpnetstack, such as [::]/0.
func formatNetwork(network netip.Prefix) string {
	if network.Addr().Is4() {
		return network.String()
	}
	return fmt.Sprintf("[%s]/%d", network.Addr(), network.Bits())
}

func slirp4netnsArguments(namespace string, server netip.Addr) []string {
	arguments := []string{
		"--disable-host-loopback", "--enable-ipv6", "--mtu=" + strconv.Itoa(network.MaxMTU),
		"--ready-fd=" + strconv.Itoa(readyFD), "--netns-type=path",
	}
	if !server.IsValid() {
		arguments = append(arguments, "--disable-dns")
	}
	return append(arguments, namespace, deviceName)
}

// connectTool uses an external program.
func (c Config) connectTool(ctx context.Context, tool *tool, program string, pool *network.Pool, cleanup *sysutil.Cleanup) (*Connection, error) {
	if c.OutboundInterface != "" || c.Mark != 0 {
		return nil, fmt.Errorf("%s supports neither an outbound interface nor marks", tool.name)
	}
	slog.Debug("the session uses an external network stack", "program", program)
	gateway, err := netns.Create(ctx, netns.Config{UserNamespace: !c.Root})
	if err != nil {
		return nil, err
	}
	cleanup.Add(gateway.Close)
	connection := &Connection{}
	device := network.Device{
		End: network.End{Space: gateway, Name: deviceName}, Ethernet: true, Persistent: true, MTU: network.MaxMTU,
	}
	var gateways []netip.Addr
	for _, version := range c.Versions {
		own := toolNetworks[version]
		pool.Avoid(own.device.Masked())
		device.Addresses, gateways = append(device.Addresses, own.device), append(gateways, own.gateway)
	}
	if !c.DNS.IsValid() && len(c.Servers) > 0 && !slices.ContainsFunc(c.Servers, isReachable) {
		c.DNS = c.Servers[0]
	}
	if tool.readsResolvConf && len(c.Servers) == 0 || !tool.readsResolvConf && c.DNS.IsLinkLocalUnicast() {
		c.DNS = netip.Addr{}
	}
	if c.DNS.IsValid() {
		connection.DNS = toolNetworks[network.VersionOf(c.DNS)].dns
	}
	file, err := device.Create()
	if err != nil {
		return nil, err
	}
	file.Close() // Only one program can use it.
	if err := device.AddDefaultRoutes(gateways...); err != nil {
		return nil, err
	}
	if connection.Link, err = c.newLink(pool); err != nil {
		return nil, err
	}
	link := connection.Link
	link.Outer = network.End{Space: gateway, Name: nextName}
	if err := network.Connect(link, filter(connection.DNS)); err != nil {
		return nil, err
	}
	cmd := exec.Command(program, tool.arguments(fmt.Sprintf("/proc/%d/ns/net", gateway.PID()), c.DNS)...)
	if connection.stack, err = startTool(ctx, tool, cmd, cleanup); err != nil {
		return nil, fmt.Errorf("cannot start %s: %w", tool.name, err)
	}
	return connection, nil
}

// isReachable says whether a set can use a DNS server directly. It must not only answer the host itself, and its address
// must not belong to the networks that the programs use themselves.
func isReachable(server netip.Addr) bool {
	for _, own := range toolNetworks {
		if own.device.Contains(server) {
			return false
		}
	}
	return !dns.IsLocal(server)
}

// filter returns the rules for packets to a program. The session can only use the DNS server of the program itself.
func filter(server netip.Addr) network.Filter {
	var rules []nft.Rule
	if server.IsValid() {
		for _, protocol := range []nft.Protocol{nft.UDP, nft.TCP} {
			rules = append(rules, nft.Rule{nft.To(netip.PrefixFrom(server, server.BitLen())), nft.ToPort(protocol, dnsPort), nft.Accept()})
		}
	}
	networks := append(netstack.Unavailable(),
		toolNetworks[network.IPv4].device.Masked(), toolNetworks[network.IPv6].device.Masked())
	for _, network := range networks {
		rules = append(rules, nft.Rule{nft.In(nextName), nft.To(network), nft.Drop()})
	}
	return network.Filter{Exceptions: rules}
}

// process is a running external program.
type process struct {
	*sysutil.Process
	tool   *tool
	output *sysutil.Output
}

// startTool starts the program and waits until it is ready.
func startTool(ctx context.Context, tool *tool, cmd *exec.Cmd, cleanup *sysutil.Cleanup) (*process, error) {
	ready, signal, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer ready.Close()
	defer signal.Close()
	output, stderr, err := sysutil.NewOutput()
	if err != nil {
		return nil, err
	}
	defer stderr.Close()
	cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = stderr, stderr, []*os.File{signal}
	started, err := sysutil.Start(cmd)
	if err != nil {
		return nil, err
	}
	p := &process{started, tool, output}
	cleanup.Add(p.stop)
	stderr.Close()
	signal.Close() // Otherwise, the end of the program would go unnoticed.

	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, func() { ready.SetReadDeadline(time.Now()) })()
	_, err = io.ReadFull(ready, make([]byte, 1))
	switch {
	case ctx.Err() != nil:
		return nil, context.Cause(ctx)
	case errors.Is(err, io.EOF):
		select {
		case <-p.Done():
			return nil, p.Wait()
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	case err != nil:
		return nil, err
	}
	return p, nil
}

// stop ends the program as soon as it has passed on what it has received from others, because it has already confirmed the
// receipt of it.
func (p *process) stop() error {
	select {
	case <-p.Done(): // Its process ID can already belong to another one.
		return nil
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), finishTimeout)
	defer cancel()
	if !network.AwaitClosing(ctx, network.Relay{Space: network.Current, PID: p.PID()}, p.tool.acceptsFirst) {
		slog.Warn("Servers have not received everything that the programs have sent.", "program", p.tool.name)
		if err := p.WithPID(network.ResetOnExit); err != nil {
			slog.Debug("servers can mistake the end of the program for the end of its data", "error", err)
		}
	}
	return p.Stop(stopGrace)
}

// Wait waits until the program has ended, and returns the reason. It never returns nil.
func (p *process) Wait() error {
	reason := "without an error"
	if err := p.Process.Wait(); err != nil {
		reason = err.Error()
	}
	text := []string{fmt.Sprintf("%s has ended: %s", p.tool.name, reason), p.output.AfterEnd()}
	return errors.New(strings.Join(slices.DeleteFunc(text, func(s string) bool { return s == "" }), "\n"))
}
