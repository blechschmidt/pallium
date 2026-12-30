package network

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
)

// ShareEthernet creates a network interface at this end that is connected with the same Ethernet network as the parent, but
// has its own hardware address. The parent remains as it is.
//
// The interface is for programs that exchange Ethernet frames of their own, for example for PPPoE. It does not have an IP
// address, and the kernel does not reveal those of the other interfaces to this network.
func (e End) ShareEthernet(parent End) error {
	namespace, err := openNamespace(e.Space)
	if err != nil {
		return err
	}
	defer namespace.Close()
	// Before version 6.15, the kernel also rejects a name that exists in the namespace of the parent. The name can be the
	// same, so the interface only gets it in its own namespace.
	created := e
	created.Name = temporaryName()
	err = parent.withLink(func(handle *netlink.Handle, link netlink.Link) error {
		if link.Attrs().Flags&net.FlagUp == 0 {
			return fmt.Errorf("the network interface %s is not active", parent.Name)
		}
		attributes := netlink.NewLinkAttrs()
		attributes.Name, attributes.HardwareAddr = created.Name, newHardwareAddr()
		attributes.ParentIndex, attributes.Namespace = link.Attrs().Index, netlink.NsFd(int(namespace.Fd()))
		if err := handle.LinkAdd(&netlink.Macvlan{LinkAttrs: attributes, Mode: netlink.MACVLAN_MODE_PRIVATE}); err != nil {
			return fmt.Errorf("cannot create another network interface at the network of %s: %w", parent.Name, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return created.withLink(func(handle *netlink.Handle, link netlink.Link) error {
		if err := handle.LinkSetName(link, e.Name); err != nil {
			return fmt.Errorf("cannot give the name %s to a network interface: %w", e.Name, err)
		}
		link.Attrs().Name = e.Name
		if err := configureIPv6(e.Name, false); err != nil {
			return err
		}
		if err := handle.LinkSetARPOff(link); err != nil {
			return fmt.Errorf("cannot disable ARP on the network interface %s: %w", e.Name, err)
		}
		return setUp(handle, link)
	})
}

// temporaryName returns a name for a network interface that does not exist anywhere.
func temporaryName() string {
	random := make([]byte, 4)
	rand.Read(random)
	return "pallium" + hex.EncodeToString(random)
}

// FindPPP returns the device of a PPP connection in a network namespace. If there is none, its name is empty.
func FindPPP(space Space) (End, error) {
	end := End{Space: space}
	err := space.Do(func() error {
		return withNetlink(func(handle *netlink.Handle) error {
			links, err := listLinks(handle)
			for _, link := range links {
				if link.Attrs().EncapType == "ppp" {
					end.Name = link.Attrs().Name
				}
			}
			return err
		})
	})
	return end, err
}
