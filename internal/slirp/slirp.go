package slirp

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netstack"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const dnsPort = 53

// Config describes how a set of namespaces is connected.
type Config struct {
	Backend config.SlirpBackend
	// Programs contains the paths of external programs from the global configuration.
	Programs map[string]string
	// Set is the end of the link in the set.
	Set network.End
	// Versions contains the IP versions of the link.
	Versions []network.Version
	// DNS is a DNS server that only answers the host itself. If it is valid, the set gets access to it, see
	// [Connection].
	DNS netip.Addr
	// Servers contains the DNS servers in the file resolv.conf. If the set cannot reach any of them because an external
	// program uses their addresses itself, it gets access to the first one in the same way.
	Servers []netip.Addr
	// OutboundInterface is the interface through which the traffic leaves the host. By default, the routes of the host
	// apply. External programs do not support it.
	OutboundInterface string
	// Mark is the mark of all packets that leave the host, unless it is zero. External programs do not support it.
	Mark uint32
	// Root says whether the current process has root privileges on the host.
	Root bool
}

// Connection connects a set of namespaces with the network of the host.
type Connection struct {
	// Link is the link to the set. Its outer end is not accessible.
	Link network.Link
	// DNS is the address at which the set reaches the DNS server from the configuration. It is invalid if the set can use its
	// servers directly, or if the program does not support this.
	DNS netip.Addr

	stack stack
}

// stack is a running network stack.
type stack interface {
	PID() int
	Done() <-chan struct{}
	Wait() error
}

// Connect connects a set of namespaces with the network of the host. The set has no routes yet. The pool provides the
// networks. The context applies only to the setup.
func Connect(ctx context.Context, config Config, pool *network.Pool, cleanup *sysutil.Cleanup) (*Connection, error) {
	tool, program, err := selectTool(config.Backend, config.Programs)
	if err != nil {
		return nil, err
	}
	if err := pool.AvoidUsed(); err != nil {
		return nil, err
	}
	if tool != nil {
		return config.connectTool(ctx, tool, program, pool, cleanup)
	}
	return config.connectEmbedded(ctx, pool, cleanup)
}

// connectEmbedded uses the network stack of pallium itself.
func (c Config) connectEmbedded(ctx context.Context, pool *network.Pool, cleanup *sysutil.Cleanup) (*Connection, error) {
	link, err := c.newLink(pool)
	if err != nil {
		return nil, err
	}
	device, err := network.Device{End: link.Inner, MTU: link.MTU, Addresses: link.InnerAddresses()}.Create()
	if err != nil {
		return nil, err
	}
	defer device.Close()
	settings := netstack.Config{
		Addresses: link.OuterAddresses(), MTU: uint32(link.MTU), Interface: c.OutboundInterface, Mark: c.Mark,
	}
	connection := &Connection{Link: link}
	if c.DNS.IsValid() {
		settings.DNS = netip.AddrPortFrom(c.DNS, dnsPort)
		if own, ok := link.Network(network.VersionOf(c.DNS)); ok {
			connection.DNS = network.OuterAddress(own)
		}
	}
	if connection.stack, err = netstack.Start(ctx, device, settings, netstack.Options{Root: c.Root}, cleanup); err != nil {
		return nil, err
	}
	return connection, nil
}

// newLink returns a link that ends in the set.
func (c Config) newLink(pool *network.Pool) (network.Link, error) {
	networks, err := pool.TakeAll(c.Versions)
	return network.Link{Inner: c.Set, Networks: networks, MTU: network.MaxMTU}, err
}

// PID returns the ID of the process that passes the data on. It belongs to the network namespace of the host.
func (c *Connection) PID() int { return c.stack.PID() }

// Done returns a channel that is closed when the connection does not work any more. This is not supposed to happen
// before the cleanup.
func (c *Connection) Done() <-chan struct{} { return c.stack.Done() }

// Wait waits until the connection does not work any more, and returns the reason. It never returns nil.
func (c *Connection) Wait() error {
	return fmt.Errorf("the session has lost its connection to the network: %w", c.stack.Wait())
}
