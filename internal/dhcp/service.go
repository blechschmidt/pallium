package dhcp

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/relay"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// maxServers limits the number of DNS servers that the machines get for each IP version. Most only use two or three.
const maxServers = 16

// Config describes the network of a bridge.
type Config struct {
	// Link is the bridge. The machines are at its inner end, and use the outer one as their gateway.
	Link network.Link
	// DNS contains the DNS servers of the last set.
	DNS []netip.Addr
}

// Start configures the machines at a bridge until the cleanup.
func Start(config Config, cleanup *sysutil.Cleanup) error {
	if err := config.start(cleanup); err != nil {
		return fmt.Errorf("cannot start the DHCP server: %w", err)
	}
	return nil
}

func (c Config) start(cleanup *sysutil.Cleanup) error {
	link, err := c.Link.Outer.Interface()
	if err != nil {
		return err
	}
	cleanup.Add(link.Close)
	servers := c.DNS
	if len(servers) == 0 || slices.ContainsFunc(servers, dns.IsLocal) {
		// Other machines cannot use all of the servers, or it is not known which one the programs of the last set use.
		servers = nil
		for _, own := range c.Link.OuterAddresses() {
			servers = append(servers, own.Addr())
		}
		if err := dns.StartRelay(c.Link.Outer, servers, dns.Endpoints(c.DNS...), cleanup); err != nil {
			return err
		}
	}
	for _, prefix := range c.Link.Networks {
		version := network.VersionOf(prefix.Addr())
		var usable []netip.Addr
		for _, server := range servers {
			if network.VersionOf(server) == version && len(usable) < maxServers {
				usable = append(usable, server)
			}
		}
		start := c.startIPv4
		if version == network.IPv6 {
			start = c.startIPv6
		}
		if err := start(link, prefix, usable, cleanup); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) startIPv4(link *network.Interface, prefix netip.Prefix, dns []netip.Addr, cleanup *sysutil.Cleanup) error {
	conn, err := c.Link.Outer.ListenPacket("udp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(serverPort)))
	if err != nil {
		return err
	}
	server := newServer4(prefix, dns, link)
	relay.Serve(conn, func(ctx context.Context) { server.serve(ctx, conn.(*net.UDPConn)) }, cleanup)
	return nil
}

func (c Config) startIPv6(link *network.Interface, prefix netip.Prefix, dns []netip.Addr, cleanup *sysutil.Cleanup) error {
	conn, err := c.Link.Outer.ListenPacket("udp6", net.JoinHostPort("::", strconv.Itoa(serverPort6)))
	if err != nil {
		return err
	}
	server, err := newServer6(link, conn.(*net.UDPConn), dns)
	if err != nil {
		conn.Close()
		return err
	}
	relay.Serve(conn, server.serve, cleanup)

	if conn, err = c.Link.Outer.ListenPacket(fmt.Sprintf("ip6:%d", unix.IPPROTO_ICMPV6), "::"); err != nil {
		return err
	}
	router, err := newRouter(link, conn, prefix, dns)
	if err != nil {
		conn.Close()
		return err
	}
	relay.Serve(conn, router.serve, cleanup)
	relay.Serve(io.NopCloser(nil), router.advertise, cleanup) // It ends first, because its last message needs the socket.
	return nil
}
