package network

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// neighborInterval is the time between two attempts to find the answer of a neighbor.
const neighborInterval = 10 * time.Millisecond

// Interface is the network interface at an [End]. Its methods can be used on any thread.
type Interface struct {
	Index        int
	HardwareAddr net.HardwareAddr
	MTU          int
	handle       *netlink.Handle
}

// Interface returns the network interface. Close it after use, because it keeps the network namespace alive.
func (e End) Interface() (*Interface, error) {
	i := &Interface{}
	err := e.Space.Do(func() (err error) {
		i.handle, err = netlink.NewHandle(unix.NETLINK_ROUTE)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("cannot access the network configuration: %w", err)
	}
	link, err := getLink(i.handle, e.Name)
	if err != nil {
		i.handle.Close()
		return nil, err
	}
	i.Index, i.HardwareAddr, i.MTU = link.Attrs().Index, link.Attrs().HardwareAddr, link.Attrs().MTU
	return i, nil
}

// Close releases the resources.
func (i *Interface) Close() error {
	i.handle.Close()
	return nil
}

// LinkLocal returns the link-local IPv6 address. The kernel assigns it a moment after both ends of a link are active. As
// long as there is none, the result is invalid.
func (i *Interface) LinkLocal() (netip.Addr, error) {
	link := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: i.Index}}
	addresses, err := consistently(func() ([]netlink.Addr, error) { return i.handle.AddrList(link, netlink.FAMILY_V6) })
	if err != nil {
		return netip.Addr{}, fmt.Errorf("cannot list the addresses: %w", err)
	}
	for _, address := range addresses {
		own := prefixOf(address.IPNet).Addr()
		if own.IsLinkLocalUnicast() && address.Flags&unix.IFA_F_TENTATIVE == 0 {
			return own, nil
		}
	}
	return netip.Addr{}, nil
}

// SetNeighbor says which machine at the link has an IP address. The kernel sends packets to it without asking.
func (i *Interface) SetNeighbor(address netip.Addr, hardware net.HardwareAddr) error {
	neighbor := i.neighbor(address)
	neighbor.State, neighbor.HardwareAddr = netlink.NUD_STALE, hardware
	if err := i.handle.NeighSet(neighbor); err != nil {
		return fmt.Errorf("cannot set the hardware address of %s: %w", address, err)
	}
	return nil
}

// FindNeighbor asks which machine at the link has an IP address. If nobody answers in time, the result is nil.
func (i *Interface) FindNeighbor(address netip.Addr, timeout time.Duration) (net.HardwareAddr, error) {
	neighbor := i.neighbor(address)
	i.handle.NeighDel(neighbor) // If there is no entry yet, this fails.
	neighbor.Flags = netlink.NTF_USE
	if err := i.handle.NeighSet(neighbor); err != nil {
		return nil, fmt.Errorf("cannot look for the address %s: %w", address, err)
	}
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(neighborInterval) {
		neighbors, err := consistently(func() ([]netlink.Neigh, error) {
			return i.handle.NeighList(i.Index, neighbor.Family)
		})
		if err != nil {
			return nil, fmt.Errorf("cannot list the hardware addresses: %w", err)
		}
		for _, found := range neighbors {
			if found.IP.Equal(neighbor.IP) && found.State&netlink.NUD_REACHABLE != 0 {
				return found.HardwareAddr, nil
			}
		}
	}
	return nil, nil
}

func (i *Interface) neighbor(address netip.Addr) *netlink.Neigh {
	return &netlink.Neigh{LinkIndex: i.Index, Family: VersionOf(address).family(), IP: address.AsSlice()}
}
