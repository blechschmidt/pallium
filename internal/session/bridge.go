package session

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/blechschmidt/pallium/internal/dhcp"
	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/network"
)

// addBridge connects the last hop with the host in the opposite direction, if the profile contains a bridge.
func (c *chain) addBridge(ctx context.Context) error {
	bridge := c.Config.Network.Bridge
	if bridge == nil {
		return nil
	}
	last := c.sets[len(c.sets)-1]
	settings := network.Bridge{
		Name: bridge.Name, Set: network.End{Space: last, Name: bridgeName}, Versions: c.versions, Routes: bridge.Routes,
		ReservedBypass: !bridge.DisableReservedBypass,
	}
	if bridge.EthernetBridge != nil {
		settings.Ethernet = &network.EthernetBridge{Name: bridge.EthernetBridge.Name, Devices: bridge.EthernetBridge.Devices}
	}
	if err := warnAboutBypass(settings); err != nil {
		return err
	}
	link, err := c.host.AddBridge(ctx, settings, c.pool, c.cleanup)
	if err != nil {
		return err
	}
	slog.Debug("the bridge exists", "interface", link.Inner.Name, "networks", link.Networks)
	if err := c.captureLink(link, len(c.sets)-1, onHost); err != nil {
		return err
	}
	if !bridge.DHCP {
		return nil
	}
	return dhcp.Start(dhcp.Config{Link: link, DNS: dns.ParseResolvConf(c.resolvConf)}, c.cleanup)
}

// warnAboutBypass tells the user which traffic of the host does not use the bridge, although this looks different.
func warnAboutBypass(bridge network.Bridge) error {
	resolvConf, _, err := hostResolvConf()
	if err != nil {
		return err
	}
	versions, servers := bypass(bridge, dns.ParseResolvConf(resolvConf))
	for _, version := range versions {
		switch found, err := network.HasDefaultRoute(version, ""); {
		case err != nil:
			return err
		case found:
			slog.Warn(fmt.Sprintf("The %v traffic of the system does not use the bridge. Add a route to the profile if it should.",
				version), "route", network.DefaultRoute(version))
		}
	}
	for _, server := range servers {
		slog.Warn("The system does not use the bridge for its DNS server, whose operator therefore sees which names programs look up. "+
			"Configure a server on the internet to avoid this.", "server", server)
	}
	return nil
}

// bypass returns the IP versions and those of the given DNS servers for which the host does not use a bridge. If the bridge does not lead
// to the internet, it is obviously only for some networks, and the results are empty.
func bypass(bridge network.Bridge, servers []netip.Addr) ([]network.Version, []netip.Addr) {
	internet := network.ReachOf(bridge.Routes).Internet
	if len(internet) == 0 {
		return nil, nil
	}
	var versions []network.Version
	for _, version := range bridge.Versions {
		if !slices.Contains(internet, version) {
			versions = append(versions, version)
		}
	}
	return versions, slices.DeleteFunc(slices.Clone(servers), func(server netip.Addr) bool {
		// It is not known which servers a server on the host itself asks.
		return server.IsLoopback() || server.IsUnspecified() || bridge.LeadsTo(server)
	})
}
