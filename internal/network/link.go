package network

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netaddr"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// Space is a network namespace, for example that of a [netns.Namespace].
//
// [netns.Namespace]: https://pkg.go.dev/github.com/blechschmidt/pallium/internal/netns#Namespace
type Space interface {
	// Do calls a function on a thread in the network namespace. The function must not start goroutines.
	Do(f func() error) error
}

// Current is the network namespace of the current process.
var Current Space = current{}

type current struct{}

func (current) Do(f func() error) error { return f() }

// End is one end of a [Link].
type End struct {
	Space Space
	// Name is the name of the network interface.
	Name string
}

// Link connects two network namespaces with a pair of virtual interfaces. The outer namespace is the gateway of the
// inner one.
type Link struct {
	Outer, Inner End
	// Networks contains at most one network for each IP version.
	Networks []netip.Prefix
	// MTU is the size of the largest packet. If it is zero, the kernel uses that of Ethernet.
	MTU int
}

// OuterAddress returns the address of the outer end in a network of a link.
func OuterAddress(network netip.Prefix) netip.Addr { return network.Masked().Addr().Next() }

// InnerAddress returns the address of the inner end in a network of a link.
func InnerAddress(network netip.Prefix) netip.Addr { return OuterAddress(network).Next() }

// Connect connects two sets of namespaces. The outer set forwards the traffic of the inner one according to the filter,
// and hides its addresses.
func Connect(link Link, filter Filter) error {
	if err := link.outerRules(filter); err != nil {
		return err
	}
	if err := link.create(); err != nil {
		return err
	}
	return link.configure()
}

// outerRules prepares the outer set before the interface exists.
func (l Link) outerRules(filter Filter) error {
	return l.Outer.Space.Do(func() error {
		if err := setTable(l.Outer.Name, l.Networks, filter).Load(); err != nil {
			return err
		}
		for _, network := range l.Networks {
			if err := sysutil.WriteSysctl(forwardingParameter(VersionOf(network.Addr())), "1"); err != nil {
				return err
			}
		}
		return nil
	})
}

// create creates the pair of interfaces.
func (l Link) create() error {
	namespace, err := openNamespace(l.Outer.Space)
	if err != nil {
		return err
	}
	defer namespace.Close()
	return l.Inner.Space.Do(func() error {
		return withNetlink(func(handle *netlink.Handle) error {
			attributes := netlink.NewLinkAttrs()
			attributes.Name, attributes.HardwareAddr, attributes.MTU = l.Inner.Name, newHardwareAddr(), l.MTU
			err := handle.LinkAdd(&netlink.Veth{
				LinkAttrs: attributes, PeerName: l.Outer.Name, PeerHardwareAddr: newHardwareAddr(), PeerMTU: uint32(l.MTU),
				PeerNamespace: netlink.NsFd(int(namespace.Fd())),
			})
			switch {
			case errors.Is(err, unix.EEXIST):
				return l.explainDuplicate()
			case err != nil:
				return fmt.Errorf("cannot create the network interfaces %s and %s: %w", l.Inner.Name, l.Outer.Name, err)
			}
			return nil
		})
	})
}

// openNamespace returns a file that stands for a network namespace in requests to the kernel.
func openNamespace(space Space) (file *os.File, err error) {
	err = space.Do(func() (err error) {
		file, err = os.Open("/proc/thread-self/ns/net")
		return err
	})
	return file, err
}

// newHardwareAddr returns a random address for a virtual interface.
//
// The kernel would choose one as well, but on systems with systemd, udev replaces it a moment later. The other end of the
// link may already know the old address by then. It would send its packets there for several seconds, and the kernel
// would discard them.
func newHardwareAddr() net.HardwareAddr {
	address := make(net.HardwareAddr, 6)
	rand.Read(address)
	address[0] = address[0]&^1 | 2 // It belongs to a single interface and has not been assigned by a manufacturer.
	return address
}

// explainDuplicate finds out which of the two names is in use.
func (l Link) explainDuplicate() error {
	for _, end := range []End{l.Inner, l.Outer} {
		found := false
		err := end.Space.Do(func() error {
			return withNetlink(func(handle *netlink.Handle) (err error) {
				_, found, err = findLink(handle, end.Name)
				return err
			})
		})
		if err != nil {
			return err
		}
		if found {
			return errDuplicate(end.Name)
		}
	}
	return fmt.Errorf("there was already a network interface with the name %s or %s", l.Inner.Name, l.Outer.Name)
}

func errDuplicate(name string) error {
	return fmt.Errorf("there is already a network interface with the name %q", name)
}

// configure assigns the addresses and activates both interfaces.
func (l Link) configure() error {
	return errors.Join(l.Outer.configure(l.OuterAddresses()), l.Inner.configure(l.InnerAddresses()))
}

// OuterAddresses returns the addresses of the outer end. The lengths of the prefixes are those of the networks.
func (l Link) OuterAddresses() []netip.Prefix { return l.addresses(OuterAddress) }

// InnerAddresses returns the addresses of the inner end. The lengths of the prefixes are those of the networks.
func (l Link) InnerAddresses() []netip.Prefix { return l.addresses(InnerAddress) }

func (l Link) addresses(ofEnd func(netip.Prefix) netip.Addr) []netip.Prefix {
	addresses := make([]netip.Prefix, len(l.Networks))
	for i, network := range l.Networks {
		addresses[i] = netip.PrefixFrom(ofEnd(network), network.Bits())
	}
	return addresses
}

// withLink calls a function with the interface and a handle for its network namespace.
func (e End) withLink(f func(*netlink.Handle, netlink.Link) error) error {
	return e.Space.Do(func() error {
		return withNetlink(func(handle *netlink.Handle) error {
			link, err := getLink(handle, e.Name)
			if err != nil {
				return err
			}
			return f(handle, link)
		})
	})
}

// configure assigns the addresses to the interface and activates it.
func (e End) configure(addresses []netip.Prefix) error {
	return e.withLink(func(handle *netlink.Handle, link netlink.Link) error {
		if err := configureIPv6(e.Name, len(filterVersion(addresses, IPv6)) > 0); err != nil {
			return err
		}
		for _, address := range addresses {
			own := &netlink.Addr{IPNet: ipNet(address)}
			if address.Addr().Is6() {
				own.Flags = unix.IFA_F_NODAD
			}
			if err := handle.AddrAdd(link, own); err != nil {
				return fmt.Errorf("cannot assign the address %s to the interface %s: %w", own.IPNet, e.Name, err)
			}
		}
		return setUp(handle, link)
	})
}

// configureIPv6 prepares an interface that is not active yet. Without IPv6, it must not have an address at all, because
// the other side could offer itself as the default route with router advertisements.
func configureIPv6(name string, enable bool) error {
	directory := "net/ipv6/conf/" + name + "/"
	if !enable {
		return writeIfPresent(directory+"disable_ipv6", "1")
	}
	return errors.Join(
		// IPv6 can be disabled by default. The error of a kernel without IPv6 is clear enough.
		sysutil.WriteSysctl(directory+"disable_ipv6", "0"),
		// The detection of duplicate addresses would delay their use, also that of the link-local ones.
		sysutil.WriteSysctl(directory+"accept_dad", "0"),
		// There are router advertisements for other machines at a bridge. The host itself must not get its default route from
		// them.
		sysutil.WriteSysctl(directory+"accept_ra", "0"),
	)
}

// AddRoutes lets the inner namespace reach the given networks through the outer one. The link needs a network of the
// same IP version.
func (l Link) AddRoutes(destinations ...netip.Prefix) error {
	return l.Inner.Space.Do(func() error {
		return withNetlink(func(handle *netlink.Handle) error {
			return l.addRoutes(handle, l.Inner.Name, destinations, unix.RT_TABLE_MAIN)
		})
	})
}

// addRoutes adds the routes to a table of the namespace of the calling thread, which is the inner one. The interface can
// be a bridge that contains the one of the link.
func (l Link) addRoutes(handle *netlink.Handle, name string, destinations []netip.Prefix, table int) error {
	link, err := getLink(handle, name)
	if err != nil {
		return err
	}
	for _, destination := range netaddr.Minimize(destinations) {
		network, ok := l.Network(VersionOf(destination.Addr()))
		if !ok {
			return fmt.Errorf("cannot add a route to %s, because the link does not support this IP version", destination)
		}
		route := &netlink.Route{
			LinkIndex: link.Attrs().Index, Dst: ipNet(destination), Gw: OuterAddress(network).AsSlice(), Table: table,
			Protocol: protocol,
		}
		if err := handle.RouteAdd(route); err != nil {
			return fmt.Errorf("cannot add a route to %s through the interface %s: %w", destination, name, err)
		}
	}
	return nil
}

// Network returns the network of the given IP version.
func (l Link) Network(version Version) (netip.Prefix, bool) {
	for _, network := range l.Networks {
		if VersionOf(network.Addr()) == version {
			return network, true
		}
	}
	return netip.Prefix{}, false
}

// withNetlink calls a function with a handle for the network namespace of the calling thread.
func withNetlink(f func(*netlink.Handle) error) error {
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("cannot access the network configuration: %w", err)
	}
	defer handle.Close()
	return f(handle)
}

// getLink returns the interface with the given name, or an error if there is none.
func getLink(handle *netlink.Handle, name string) (netlink.Link, error) {
	link, found, err := findLink(handle, name)
	if err == nil && !found {
		err = fmt.Errorf("there is no network interface with the name %q", name)
	}
	return link, err
}

// findLink returns the interface with the given name and says whether it exists.
func findLink(handle *netlink.Handle, name string) (netlink.Link, bool, error) {
	link, err := handle.LinkByName(name)
	var notFound netlink.LinkNotFoundError
	switch {
	case errors.As(err, &notFound):
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("cannot examine the network interface %s: %w", name, err)
	}
	return link, true, nil
}

func listLinks(handle *netlink.Handle) ([]netlink.Link, error) {
	links, err := consistently(handle.LinkList)
	if err != nil {
		return nil, fmt.Errorf("cannot list the network interfaces: %w", err)
	}
	return links, nil
}

func linkNames(links []netlink.Link) map[string]bool {
	names := make(map[string]bool, len(links))
	for _, link := range links {
		names[link.Attrs().Name] = true
	}
	return names
}

func setUp(handle *netlink.Handle, link netlink.Link) error {
	if err := handle.LinkSetUp(link); err != nil {
		return fmt.Errorf("cannot activate the network interface %s: %w", link.Attrs().Name, err)
	}
	return nil
}
