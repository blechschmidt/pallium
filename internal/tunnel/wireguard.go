package tunnel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/wireguard"
)

const (
	wireGuardName = "wg0"
	// ethernetMTU is the MTU of most networks. The link to the host can have a larger one if a network stack in user space is
	// at its other end, but the packets of the stack cannot be larger than that.
	ethernetMTU = 1500
	// wireGuardOverhead is the number of bytes that WireGuard adds to a packet, at most: the headers of IPv6 and UDP, and its
	// own.
	wireGuardOverhead = 40 + 8 + 32
	// minimumMTU is the smallest MTU with which IPv6 works.
	minimumMTU = 1280
)

// startWireGuard connects the hop with the peers in its configuration file. The kernel encrypts the packets, so nothing has
// to run in the background. It does not say whether the peers answer.
func (c Config) startWireGuard(ctx context.Context, hop *hops.WireGuard) (*Tunnel, error) {
	file, err := wireguard.ReadFile(hop.Config)
	if err != nil {
		return nil, err
	}
	if c.Uplink.NoUDP {
		return nil, errors.New("WireGuard requires UDP, which the previous hops do not support")
	}
	if len(file.Ignored) > 0 && !c.Quiet {
		slog.Warn("Some settings in the configuration of WireGuard have no effect in a session.", "hop", c.Index,
			"settings", strings.Join(file.Ignored, ", "))
	}
	device := network.WireGuard{
		End: network.End{Space: c.Set, Name: wireGuardName}, Settings: file.Device, MTU: cmp.Or(file.MTU, c.wireGuardMTU()),
	}
	for _, address := range file.Addresses {
		if slices.Contains(c.Versions, network.VersionOf(address.Addr())) {
			device.Addresses = append(device.Addresses, address.Addr())
		}
	}
	if device.MTU < minimumMTU && slices.ContainsFunc(device.Addresses, netip.Addr.Is6) {
		return nil, fmt.Errorf("the MTU in the configuration of WireGuard is %d, but IPv6 requires at least %d", device.MTU, minimumMTU)
	}
	destinations := routesBehind(file.Peers, device.Addresses)
	if len(destinations) == 0 {
		return nil, errors.New("the settings AllowedIPs and Address in the configuration of WireGuard have no IP version in common")
	}
	for i := range file.Peers {
		peer := &device.Settings.Peers[i]
		if peer.Host == "" {
			continue
		}
		address, err := c.findServer(ctx, peer.Host)
		if err != nil {
			return nil, err
		}
		peer.Endpoint = netip.AddrPortFrom(address, peer.Port)
	}
	if err := device.Create(); err != nil {
		return nil, err
	}
	t := &Tunnel{Device: wireGuardName, MTU: device.MTU, Reach: network.ReachOf(destinations), Servers: Servers{DNS: file.DNS}}
	if err := device.RouteFrom(c.Next, destinations, t.Reach.Restricted(c.Versions, c.KillSwitch)); err != nil {
		return nil, err
	}
	return t, nil
}

// wireGuardMTU returns the MTU with which encrypted packets are not larger than the link to the previous hop permits.
func (c Config) wireGuardMTU() int {
	mtu := ethernetMTU
	if c.Uplink.Link.MTU != 0 {
		mtu = min(mtu, c.Uplink.Link.MTU)
	}
	return max(mtu-wireGuardOverhead, minimumMTU)
}

// routesBehind returns the networks behind the peers, except those with an IP version for which the interface does not have an
// address. It could not even send the answer to such a packet.
func routesBehind(peers []wireguard.Peer, own []netip.Addr) []netip.Prefix {
	var networks []netip.Prefix
	for _, peer := range peers {
		for _, network := range peer.AllowedIPs {
			if slices.ContainsFunc(own, func(address netip.Addr) bool { return address.Is4() == network.Addr().Is4() }) {
				networks = append(networks, network)
			}
		}
	}
	return networks
}
