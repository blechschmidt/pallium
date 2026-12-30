package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/blechschmidt/pallium/internal/network"
)

const (
	dnsPort = 53
	// lookupTimeout is the time that a DNS server has for its answer, and lookupRounds is how often pallium asks all of them.
	// The C library uses the same values.
	lookupTimeout = 5 * time.Second
	lookupRounds  = 2
)

// findServer returns the address of a server that the user has specified with its name or address. It makes sure that the
// programs of the hop can reach this address.
func (c Config) findServer(ctx context.Context, host string) (netip.Addr, error) {
	addresses, isName := []netip.Addr(nil), false
	if address, err := netip.ParseAddr(host); err == nil {
		addresses = append(addresses, address)
	} else {
		isName = true
		if addresses, err = c.lookUp(ctx, host); err != nil {
			return netip.Addr{}, err
		}
	}
	find := func(versions []network.Version) (netip.Addr, bool) {
		i := slices.IndexFunc(addresses, func(a netip.Addr) bool { return slices.Contains(versions, network.VersionOf(a)) })
		if i < 0 {
			return netip.Addr{}, false
		}
		return addresses[i], true
	}
	if address, ok := find(c.Uplink.Available); ok {
		return address, nil
	}
	if address, ok := find(c.Uplink.Provided); ok { // for example in the local network
		return address, c.Uplink.Link.AddRoutes(netip.PrefixFrom(address, address.BitLen()))
	}
	server := host
	if isName {
		server = fmt.Sprintf("%s (%s)", host, addresses[0])
	}
	return netip.Addr{}, fmt.Errorf("cannot connect to %s, because the previous hop does not support %v",
		server, network.VersionOf(addresses[0]))
}

// lookUp returns the addresses of a server. At least one address is there if there is no error.
//
// If the hop is directly connected with the host, the host looks up the name, because its DNS server may not be available
// in the session. In all other cases, the query takes the same way as the connection.
func (c Config) lookUp(ctx context.Context, name string) ([]netip.Addr, error) {
	var addresses []netip.Addr
	var err error
	switch {
	case c.Via == "":
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	case len(c.Uplink.DNS) == 0:
		return nil, fmt.Errorf("cannot look up the name %s, because there is no DNS server. Set one with the property \"dns\" of the "+
			"previous hop", name)
	default:
		addresses, err = nameServers{c.Uplink.DNS, func(ctx context.Context, protocol string, server netip.Addr) (conn net.Conn, err error) {
			err = c.Set.Do(func() error {
				conn, err = new(net.Dialer).DialContext(ctx, protocol, netip.AddrPortFrom(server, dnsPort).String())
				return err
			})
			return conn, err
		}}.lookUp(ctx, name)
	}
	if err != nil {
		reason := err.Error()
		if details := (*net.DNSError)(nil); errors.As(err, &details) {
			reason = details.Err // The message would contain the server of the host.
		}
		return nil, fmt.Errorf("cannot look up the name %s: %s", name, reason)
	}
	for i := range addresses {
		addresses[i] = addresses[i].Unmap()
	}
	return addresses, nil
}

// nameServers looks up names with DNS servers that are not those of the host.
type nameServers struct {
	servers []netip.Addr
	// dial connects to one of the servers.
	dial func(ctx context.Context, protocol string, server netip.Addr) (net.Conn, error)
}

// lookUp returns the addresses of a name.
//
// The order of the servers matters, because possibly only the first one knows the names in a private network. The next one is
// only asked if there is no answer. If a server says that a name does not exist, this is the result.
func (n nameServers) lookUp(ctx context.Context, name string) (addresses []netip.Addr, err error) {
	for range lookupRounds {
		for _, server := range n.servers {
			addresses, err = n.ask(ctx, server, name)
			if err == nil || isNotFound(err) || ctx.Err() != nil {
				return addresses, err
			}
		}
	}
	return nil, err
}

// ask looks up a name with a single server. First come the IPv4 addresses.
func (n nameServers) ask(ctx context.Context, server netip.Addr, name string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, protocol, _ string) (net.Conn, error) {
		return n.dial(ctx, protocol, server) // The address in the arguments is that of a server of the host.
	}}
	// A name with a dot at its end is complete. The resolver would otherwise also ask for this name in the search domains of
	// the host, and the server would get to know them.
	name = strings.TrimSuffix(name, ".") + "."
	// With separate lookups, a server that ignores the queries for IPv6 only causes a delay. Such servers exist.
	var addresses6 []netip.Addr
	var err6 error
	done := make(chan struct{})
	go func() {
		defer close(done)
		addresses6, err6 = resolver.LookupNetIP(ctx, "ip6", name)
	}()
	addresses, err := resolver.LookupNetIP(ctx, "ip4", name)
	<-done
	switch addresses = append(addresses, addresses6...); {
	case len(addresses) > 0:
		return addresses, nil
	case isNotFound(err): // This can also mean that there are only addresses of the other version.
		return nil, err6
	default:
		return nil, err
	}
}

// isNotFound says whether an error means that a name does not exist, or that it has no address.
func isNotFound(err error) bool {
	var details *net.DNSError
	return errors.As(err, &details) && details.IsNotFound
}
