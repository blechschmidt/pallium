package network

import (
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Reach describes what can be reached through a tunnel.
type Reach struct {
	// Versions contains the IP versions with which the tunnel can be used at all.
	Versions []Version
	// Internet says whether the tunnel leads to the internet, at least with one of the versions. Otherwise, it only leads to
	// some other networks.
	Internet bool
}

// ReachOf returns the reach of a tunnel to the given networks.
func ReachOf(networks []netip.Prefix) Reach {
	var r Reach
	for _, version := range []Version{IPv4, IPv6} {
		if own := filterVersion(networks, version); len(own) > 0 {
			r.Versions = append(r.Versions, version)
			r.Internet = r.Internet || slices.ContainsFunc(own, func(network netip.Prefix) bool { return network.Contains(distant[version]) })
		}
	}
	return r
}

// Reach returns the reach of a tunnel that another program has configured. This end is its device. If there is no such
// interface, or if it is not usable yet, the result does not contain any version.
func (e End) Reach() (Reach, error) {
	var r Reach
	err := e.Space.Do(func() error {
		return withNetlink(func(handle *netlink.Handle) error {
			link, found, err := findLink(handle, e.Name)
			if err != nil || !found || link.Attrs().Flags&net.FlagUp == 0 {
				return err
			}
			for _, version := range Versions() {
				usable, err := hasAddress(handle, link, version)
				if err != nil {
					return err
				}
				route, err := defaultRoute(handle, version, "")
				if err != nil {
					return err
				}
				if route != nil && route.LinkIndex == link.Attrs().Index {
					usable, r.Internet = true, true
				}
				if usable {
					r.Versions = append(r.Versions, version)
				}
			}
			return nil
		})
	})
	return r, err
}

// hasAddress says whether an interface has an address of the IP version that is valid beyond its link.
func hasAddress(handle *netlink.Handle, link netlink.Link, version Version) (bool, error) {
	addresses, err := consistently(func() ([]netlink.Addr, error) { return handle.AddrList(link, version.family()) })
	if err != nil {
		return false, fmt.Errorf("cannot list the addresses of the interface %s: %w", link.Attrs().Name, err)
	}
	return slices.ContainsFunc(addresses, func(address netlink.Addr) bool { return address.Scope == unix.RT_SCOPE_UNIVERSE }), nil
}
