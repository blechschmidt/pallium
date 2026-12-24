package dhcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/blechschmidt/pallium/internal/netaddr"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// leaseTime is the time after which a machine has to renew its address.
	leaseTime = "12h"
	// startTimeout limits how long dnsmasq needs to start.
	startTimeout = 30 * time.Second
	// serverPort is the port of a DHCP server for IPv4, and serverPort6 that for IPv6.
	serverPort  = 67
	serverPort6 = 547
)

// Config describes a DHCP server.
type Config struct {
	// Program is the path of dnsmasq.
	Program string
	// Link is the bridge. The server runs at its outer end.
	Link network.Link
	// DNS contains the DNS servers of the last set.
	DNS []netip.Addr
}

// String returns the configuration in the format of dnsmasq.
func (c Config) String() string {
	lines := []string{
		"interface=" + c.Link.Outer.Name,
		"bind-dynamic", // Use only the addresses of this interface.
		"except-interface=lo",
		"dhcp-authoritative", // There is no other server, so a machine with an unknown address does not have to wait.
		"leasefile-ro",       // Do not write a file.
		"pid-file",
		"log-facility=-", // Standard error
		"no-hosts",
	}
	servers := make(map[bool][]string)
	forward := len(c.DNS) == 0
	for _, server := range c.DNS {
		// Other machines cannot use a server that is available only in the set.
		forward = forward || server.IsLoopback() || server.IsUnspecified() || server.IsLinkLocalUnicast()
		text := server.WithZone("").String()
		if server.Is6() {
			text = "[" + text + "]"
		}
		servers[server.Is6()] = append(servers[server.Is6()], text)
	}
	if forward {
		// By default, dnsmasq announces itself as the DNS server. It asks those in the resolv.conf of the set.
		servers = nil
	} else {
		lines = append(lines, "port=0") // No DNS server
	}
	for _, link := range c.Link.Networks {
		if link.Addr().Is4() {
			lines = append(lines,
				// The host has the address before the first one, and the last one of a network is for broadcasts.
				fmt.Sprintf("dhcp-range=%s,%s,%s,%s", network.InnerAddress(link).Next(), netaddr.Last(link).Prev(),
					net.IP(net.CIDRMask(link.Bits(), 32)), leaseTime),
				"dhcp-option=option:router,"+network.OuterAddress(link).String())
			if len(servers[false]) > 0 {
				lines = append(lines, "dhcp-option=option:dns-server,"+strings.Join(servers[false], ","))
			}
		} else {
			lines = append(lines,
				// The machines choose their addresses themselves. They learn the network and the DNS servers from router
				// advertisements. Those that do not support the latter can get the servers over DHCPv6.
				"enable-ra", fmt.Sprintf("dhcp-range=%s,ra-stateless,%d", link.Addr(), link.Bits()))
			if len(servers[true]) > 0 {
				lines = append(lines, "dhcp-option=option6:dns-server,"+strings.Join(servers[true], ","))
			}
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// Server is a running DHCP server.
type Server struct {
	process *netns.Process
	output  *sysutil.Output
}

// Start starts dnsmasq in the last set and waits until it is ready. The context applies only to the start.
func Start(ctx context.Context, set *netns.Namespace, config Config, cleanup *sysutil.Cleanup) (*Server, error) {
	server, err := start(ctx, set, config, cleanup)
	if err != nil {
		return nil, fmt.Errorf("cannot start the DHCP server: %w", err)
	}
	return server, nil
}

func start(ctx context.Context, set *netns.Namespace, config Config, cleanup *sysutil.Cleanup) (*Server, error) {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	input, err := sysutil.MemoryFile("dnsmasq.conf", config.String())
	if err != nil {
		return nil, err
	}
	defer input.Close()
	output, stderr, err := sysutil.NewOutput()
	if err != nil {
		return nil, err
	}
	process, err := set.Start(ctx, netns.Program{
		Args: []string{config.Program, "--keep-in-foreground", "--conf-file=-"}, Env: []string{}, Stdin: input, Stderr: stderr,
	})
	stderr.Close()
	if err != nil {
		return nil, err
	}
	s := &Server{process, output}
	cleanup.Add(process.Close)

	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	go func() {
		select {
		case <-process.Done():
			stop(errEnded)
		case <-ctx.Done():
		}
	}()
	for _, link := range config.Link.Networks {
		port := uint16(serverPort)
		if link.Addr().Is6() {
			port = serverPort6
		}
		if err := network.WaitForListener(ctx, set, nft.UDP, port); err != nil {
			if errors.Is(context.Cause(ctx), errEnded) {
				return nil, s.Wait()
			}
			return nil, err
		}
	}
	return s, nil
}

var errEnded = errors.New("dnsmasq has ended")

// Done returns a channel that is closed when the server has ended. This is not supposed to happen.
func (s *Server) Done() <-chan struct{} { return s.process.Done() }

// Wait waits until the server has ended, and returns the reason. It never returns nil.
func (s *Server) Wait() error {
	status, err := s.process.Wait()
	if err != nil {
		return fmt.Errorf("%w: %w", errEnded, err)
	}
	reason := fmt.Sprintf("the status %d", status.ExitStatus())
	if status.Signaled() {
		reason = fmt.Sprintf("the signal %v", status.Signal())
	}
	if output := s.output.AfterEnd(); output != "" {
		reason += ":\n" + output
	}
	return fmt.Errorf("%w with %s", errEnded, reason)
}
