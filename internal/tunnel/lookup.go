package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/blechschmidt/pallium/internal/network"
)

const dnsPort = 53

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
	resolver := net.DefaultResolver
	if c.Via != "" {
		servers := c.Uplink.DNS
		if len(servers) == 0 {
			return nil, fmt.Errorf("cannot look up the name %s, because there is no DNS server. Set one with the property \"dns\" of the "+
				"previous hop", name)
		}
		var attempts atomic.Uint32
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, protocol, _ string) (conn net.Conn, err error) {
			server := servers[int(attempts.Add(1)-1)%len(servers)] // The argument is a server of the host.
			err = c.Set.Do(func() error {
				conn, err = new(net.Dialer).DialContext(ctx, protocol, netip.AddrPortFrom(server, dnsPort).String())
				return err
			})
			return conn, err
		}}
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip", name)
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
