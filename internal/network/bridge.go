package network

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"

	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// bridgeAlias precedes the name of the interface of a bridge in the alias of the Ethernet bridge that contains it.
const bridgeAlias = "pallium "

// Bridge describes a link through which the host and other machines use a session. It leads from the host to the last
// set, which is its outer end.
//
// Traffic must not be sent through the bridge just by changing the default route, because the traffic of the session
// itself would use it as well. Its servers are not known, so there cannot be exceptions for them. Instead, there is a
// second routing table. The kernel uses it for marked packets, and only the packets of local programs are marked. The
// traffic of the session comes from another namespace. The host only forwards it, using the default table.
type Bridge struct {
	// Name is the name of the interface on the host. By default, it is generated.
	Name string
	// Set is the end in the last set.
	Set End
	// Versions contains the IP versions of the link.
	Versions []Version
	// Routes contains the networks that the programs of the host reach through the bridge.
	Routes []netip.Prefix
	// ReservedBypass excludes addresses that are not part of the internet from Routes.
	ReservedBypass bool
	// Ethernet connects the bridge to other interfaces of the host. If it is nil, there is no such connection.
	Ethernet *EthernetBridge
}

// EthernetBridge describes a virtual switch that contains the interface of a [Bridge].
type EthernetBridge struct {
	// Name is the name of the new interface. By default, it is generated.
	Name string
	// Devices contains the interfaces to connect.
	Devices []string
}

// port describes an interface of the host as it was before pallium has connected it with an Ethernet bridge.
type port struct {
	Name string
	Up   bool
	LRO  bool // The kernel disables large receive offload for ports.
}

// AddBridge creates a bridge. The pool provides the networks. Everything that belongs to the bridge is removed by the
// cleanup.
func (h *Host) AddBridge(ctx context.Context, bridge Bridge, pool *Pool, cleanup *sysutil.Cleanup) (Link, error) {
	link := Link{Outer: bridge.Set, Inner: End{Space: h.space}}
	cleanup.Add(func() error { return h.removeLink(link.Inner.Name) })
	err := h.change(ctx, func(handle *netlink.Handle) (err error) {
		if bridge.Name, err = chooseName(handle, bridge.Name, "pallium"); err != nil {
			return err
		}
		var ports []port
		if bridge.Ethernet != nil {
			ethernet := *bridge.Ethernet
			if ethernet.Name, err = chooseName(handle, ethernet.Name, "pallium-br"); err != nil {
				return err
			}
			if ports, err = ethernet.examine(handle); err != nil {
				return err
			}
			bridge.Ethernet = &ethernet
		}
		link.Inner.Name = bridge.Name
		if len(ports) > 0 {
			state, err := readState(h.file)
			if err != nil {
				return err
			}
			state.Ports[bridge.Name] = ports
			if err := writeState(h.file, state); err != nil {
				return err
			}
		}
		if link.Networks, err = chooseNetworks(handle, pool, bridge.Versions); err != nil {
			return err
		}
		return bridge.add(handle, link)
	})
	if err != nil {
		return Link{}, fmt.Errorf("cannot create the bridge: %w", err)
	}
	if len(bridge.Routes) > 0 {
		// Another session can have a bridge for the same networks. The programs of the host use it as soon as this one does not
		// have any routes. If its rules remained until its link has disappeared, the packets would bypass both for a moment.
		cleanup.Add(func() error {
			return h.undo(func(*netlink.Handle) error { return bridge.tableWithoutRoutes(link.Networks).Load() })
		})
	}
	return link, nil
}

// device returns the interface that has the addresses of the bridge: either the end of the link itself or the Ethernet bridge that
// contains it.
func (b Bridge) device() string {
	if b.Ethernet != nil {
		return b.Ethernet.Name
	}
	return b.Name
}

// add carries out all changes, starting with the rules. Those that make the programs of the host use the bridge come last.
func (b Bridge) add(handle *netlink.Handle, link Link) error {
	device := b.device()
	// From now on, the kernel tracks all connections. Only those that exist by then have to be known.
	if err := b.tableWithoutRoutes(link.Networks).Load(); err != nil {
		return err
	}
	if err := link.outerRules(Filter{}); err != nil {
		return err
	}
	if err := link.create(); err != nil {
		return err
	}
	for _, end := range []End{link.Outer, link.Inner} {
		if err := end.Space.Do(func() error { return disableChecksumOffload(end.Name) }); err != nil {
			return err
		}
	}
	if b.Ethernet != nil {
		if err := b.Ethernet.add(handle, b.Name); err != nil {
			return err
		}
		for _, version := range b.Versions {
			// The kernel can apply these rules to the traffic between the ports of an Ethernet bridge as well.
			if err := allow(b.Name, version, nft.Rule{nft.In(device), nft.Out(device)}); err != nil {
				return err
			}
		}
	}
	if err := link.Outer.configure(link.OuterAddresses()); err != nil {
		return err
	}
	// The addresses belong to the Ethernet bridge, because the kernel does not receive packets on its ports.
	if err := (End{link.Inner.Space, device}).configure(link.InnerAddresses()); err != nil {
		return err
	}
	if len(b.Routes) == 0 {
		return nil
	}
	return b.route(handle, link)
}

// route makes the programs of the host use the bridge.
func (b Bridge) route(handle *netlink.Handle, link Link) error {
	device := b.device()
	table, err := unusedTable(handle)
	if err != nil {
		return err
	}
	// According to the main table, the answers should arrive on another interface. In its strict mode, the reverse path
	// filter would discard them. The larger one of this value and that for all interfaces applies. On some systems, udev
	// restores the strict mode a moment later. The answers pass the filter anyway if it takes their mark into account.
	directory := "net/ipv4/conf/" + device + "/"
	err = errors.Join(sysutil.WriteSysctl(directory+"rp_filter", "2"), sysutil.WriteSysctl(directory+"src_valid_mark", "1"))
	if err != nil {
		return err
	}
	if err := link.addRoutes(handle, device, b.Routes, table); err != nil {
		return err
	}
	for _, version := range []Version{IPv4, IPv6} {
		if len(filterVersion(b.Routes, version)) == 0 {
			continue
		}
		marked := netlink.NewRule()
		marked.Mark, marked.Table = uint32(table), table
		// Before a packet gets its mark, the kernel looks for a route without it, and gives up if there is none. For example,
		// the host may have no route to the IPv6 internet. The same applies when it checks the sender of an answer.
		unmarked := netlink.NewRule()
		unmarked.IifName, unmarked.Priority, unmarked.Table = loopback, fallback, table
		for _, rule := range []*netlink.Rule{marked, unmarked} {
			if err := addRule(handle, version, rule); err != nil {
				return err
			}
		}
	}
	// Until now, the packets had no mark. If another session has a bridge for the same networks, they have used that one. With a mark
	// for which something is still missing, they would bypass both.
	existing, err := listConnections()
	if err != nil {
		return err
	}
	return b.table(link.Networks, existing, uint32(table)).Load()
}

// examine checks that the devices can be connected and returns their state.
func (e EthernetBridge) examine(handle *netlink.Handle) ([]port, error) {
	var ports []port
	for _, name := range e.Devices {
		link, err := getLink(handle, name)
		if err != nil {
			return nil, err
		}
		if master := link.Attrs().MasterIndex; master != 0 {
			return nil, fmt.Errorf("the network interface %s already belongs to another one, such as a bridge", name)
		}
		ports = append(ports, port{Name: link.Attrs().Name, Up: link.Attrs().Flags&net.FlagUp != 0, LRO: hasLRO(name)})
	}
	return ports, nil
}

// add creates the Ethernet bridge and connects it with its devices and the interface with the given name.
func (e EthernetBridge) add(handle *netlink.Handle, name string) error {
	attributes := netlink.NewLinkAttrs()
	attributes.Name, attributes.HardwareAddr = e.Name, newHardwareAddr()
	bridge := &netlink.Bridge{LinkAttrs: attributes}
	if err := handle.LinkAdd(bridge); err != nil {
		return fmt.Errorf("cannot create the Ethernet bridge %s: %w", e.Name, err)
	}
	if err := handle.LinkSetAlias(bridge, bridgeAlias+name); err != nil {
		return errors.Join(fmt.Errorf("cannot label the Ethernet bridge %s: %w", e.Name, err), handle.LinkDel(bridge))
	}
	if err := configureIPv6(name, false); err != nil {
		return err
	}
	for _, name := range append([]string{name}, e.Devices...) {
		link, err := getLink(handle, name)
		if err != nil {
			return err
		}
		if err := handle.LinkSetMaster(link, bridge); err != nil {
			return fmt.Errorf("cannot connect the interface %s with the Ethernet bridge %s: %w", name, e.Name, err)
		}
		if err := setUp(handle, link); err != nil {
			return err
		}
	}
	return nil
}

// sweepPorts restores the original state of the ports of those Ethernet bridges that do not have a purpose any more.
func (h *Host) sweepPorts(handle *netlink.Handle, links map[string]bool) error {
	state, err := readState(h.file)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(state.Ports)) {
		if links[name] {
			continue
		}
		for _, port := range state.Ports[name] {
			errs = append(errs, port.restore(handle))
		}
		delete(state.Ports, name)
		errs = append(errs, writeState(h.file, state))
	}
	return errors.Join(errs...)
}

// restore restores the original state of the interface, unless it does not exist any more.
func (p port) restore(handle *netlink.Handle) error {
	link, found, err := findLink(handle, p.Name)
	if err != nil || !found {
		return err
	}
	if !p.Up {
		if err := handle.LinkSetDown(link); err != nil {
			return fmt.Errorf("cannot deactivate the network interface %s: %w", p.Name, err)
		}
	}
	if p.LRO {
		return restoreLRO(p.Name)
	}
	return nil
}
