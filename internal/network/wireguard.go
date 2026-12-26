package network

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/wireguard"
)

// WireGuard describes a network interface of the kernel that exchanges encrypted packets with other computers.
type WireGuard struct {
	End
	Settings wireguard.Device
	MTU      int
	// Addresses contains the addresses of the interface. They do not cause any routes.
	Addresses []netip.Addr
}

// Create creates the interface and activates it. It disappears together with its network namespace.
func (w WireGuard) Create() error {
	err := w.Space.Do(func() error {
		return withNetlink(func(handle *netlink.Handle) error {
			attributes := netlink.NewLinkAttrs()
			attributes.Name, attributes.MTU = w.Name, w.MTU
			err := handle.LinkAdd(&netlink.Wireguard{LinkAttrs: attributes})
			switch {
			case errors.Is(err, unix.EOPNOTSUPP):
				return errors.New("the kernel does not support WireGuard, because its module \"wireguard\" is not available")
			case errors.Is(err, unix.EEXIST):
				return errDuplicate(w.Name)
			case err != nil:
				return fmt.Errorf("cannot create the WireGuard interface %s: %w", w.Name, err)
			}
			return w.Settings.Configure(w.Name)
		})
	})
	if err != nil {
		return err
	}
	own := make([]netip.Prefix, len(w.Addresses))
	for i, address := range w.Addresses {
		own[i] = netip.PrefixFrom(address, address.BitLen())
	}
	return w.configure(own)
}
