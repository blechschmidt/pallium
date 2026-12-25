package network

import (
	"errors"
	"fmt"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// MaxMTU is the MTU of links whose packets do not leave the host. The transfer of data is faster with larger packets,
// because a program takes about the same time for each of them. All programs that process the packets support this size.
const MaxMTU = 65520

// devicePath is the file through which programs create TUN and TAP devices.
const devicePath = "/dev/net/tun"

// Device describes a network interface whose packets are processed by a program, for example a network stack in user
// space.
type Device struct {
	End
	// Ethernet says whether the packets have Ethernet headers. If so, this is a TAP device, and otherwise a TUN device.
	Ethernet bool
	// Persistent says whether the interface exists independently of the program. It then disappears together with its
	// network namespace.
	Persistent bool
	MTU        int
	// Addresses contains the addresses of the interface. The lengths of the prefixes are those of its networks.
	Addresses []netip.Prefix
}

// Create creates the interface and activates it. The program exchanges packets with the kernel through the resulting
// file. As soon as nobody has opened this file any more, the interface disappears, unless it is persistent.
func (d Device) Create() (_ *os.File, err error) {
	var file *os.File
	defer func() {
		if err != nil && file != nil {
			file.Close()
		}
	}()
	err = d.Space.Do(func() (err error) {
		if file, err = d.open(); err != nil {
			return err
		}
		return withNetlink(func(handle *netlink.Handle) error {
			link, err := getLink(handle, d.Name)
			if err != nil {
				return err
			}
			if err := handle.LinkSetMTU(link, d.MTU); err != nil {
				return fmt.Errorf("cannot set the MTU of the interface %s to %d: %w", d.Name, d.MTU, err)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	if err := d.configure(d.Addresses); err != nil {
		return nil, err
	}
	return file, nil
}

// open creates the interface in the network namespace of the calling thread.
func (d Device) open() (*os.File, error) {
	fd, err := unix.Open(devicePath, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot create a virtual network interface: %w", &os.PathError{Op: "open", Path: devicePath, Err: err})
	}
	file := os.NewFile(uintptr(fd), devicePath)
	request, err := unix.NewIfreq(d.Name)
	if err == nil {
		flags := uint16(unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
		if d.Ethernet {
			flags |= unix.IFF_TAP
		} else {
			flags |= unix.IFF_TUN
		}
		request.SetUint16(flags)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, request)
	}
	if err == nil && d.Persistent {
		err = unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1)
	}
	if err != nil {
		file.Close()
		if errors.Is(err, unix.EBUSY) {
			return nil, errDuplicate(d.Name)
		}
		return nil, fmt.Errorf("cannot create the network interface %s: %w", d.Name, err)
	}
	return file, nil
}

// AddDefaultRoutes makes the gateways responsible for all addresses of their IP versions. There must be only one gateway
// for each version.
func (e End) AddDefaultRoutes(gateways ...netip.Addr) error {
	return e.Space.Do(func() error {
		return withNetlink(func(handle *netlink.Handle) error {
			link, err := getLink(handle, e.Name)
			if err != nil {
				return err
			}
			for _, gateway := range gateways {
				route := &netlink.Route{
					LinkIndex: link.Attrs().Index, Dst: ipNet(DefaultRoute(VersionOf(gateway))), Gw: gateway.AsSlice(),
				}
				if err := handle.RouteAdd(route); err != nil {
					return fmt.Errorf("cannot use %s as the gateway: %w", gateway, err)
				}
			}
			return nil
		})
	})
}
