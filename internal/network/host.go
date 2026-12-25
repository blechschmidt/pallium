package network

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// Host is what a session changes on the host. The sessions on a host do not disturb each other, and the last one
// restores the original state.
//
// Everything that belongs to a session contains the name of one of its interfaces. If the interface does not exist any
// more, the session has ended, and the rest can be removed. The next session therefore also cleans up after one that
// could not do it itself, because its supervisor has been killed.
type Host struct {
	space Space
	lock  string   // the path of the file that is locked during all changes
	path  string   // the path of the state
	file  *os.File // the state, with a shared lock
}

// OpenHost registers a session on the host, which is the given network namespace. The directory contains the state of all
// sessions. Call [Host.Close] at the end of the session, after everything else has been removed.
func OpenHost(ctx context.Context, space Space, directory string) (_ *Host, err error) {
	h := &Host{space: space, lock: filepath.Join(directory, "network.lock")}
	err = h.change(ctx, func(handle *netlink.Handle) (err error) {
		if err := checkPrivileges(handle); err != nil {
			return err
		}
		if h.path, err = statePath(directory); err != nil {
			return err
		}
		// Between the creation of the file and the shared lock, no other session can consider it as unused.
		h.file, err = os.OpenFile(h.path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		if _, err := h.cleanUp(ctx, handle); err != nil {
			return err
		}
		return sysutil.LockShared(ctx, h.file)
	})
	if err != nil {
		if h.file != nil {
			h.file.Close()
		}
		return nil, fmt.Errorf("cannot change the network of the host: %w", err)
	}
	return h, nil
}

// Close ends the use of the host by the session. If there is no other session, it restores the original state.
func (h *Host) Close() error {
	return h.undo(func(handle *netlink.Handle) error {
		defer h.file.Close()
		restored, err := h.cleanUp(context.Background(), handle)
		if !restored || err != nil {
			return err // Another session needs the file. If there was an error, the next one can try it again.
		}
		return os.Remove(h.path)
	})
}

// cleanUp removes what sessions that do not exist any more have left behind. If there is no other session, it also
// restores the original state and returns true.
func (h *Host) cleanUp(ctx context.Context, handle *netlink.Handle) (restored bool, err error) {
	alone, err := sysutil.TryLock(h.file)
	if err != nil {
		return false, err
	}
	if alone {
		if alone, err = awaitRemoval(ctx, handle); err != nil {
			return false, err
		}
	}
	if err := h.sweep(handle); err != nil || !alone {
		return false, err
	}
	return true, h.restore()
}

const (
	// undoTimeout limits how long the cleanup waits for other sessions. Changes take less than a second.
	undoTimeout = 30 * time.Second
	// removalTimeout limits how long a session waits for the end of those that have been killed.
	removalTimeout = 5 * time.Second
	// removalInterval is the time between two checks whether they have ended.
	removalInterval = 10 * time.Millisecond
)

// awaitRemoval waits until the interfaces of all sessions have disappeared. The kernel removes them in the background,
// together with their namespaces. If this takes too long, awaitRemoval returns false. In this case, there may be sessions
// that use another directory.
func awaitRemoval(ctx context.Context, handle *netlink.Handle) (bool, error) {
	timeout := time.After(removalTimeout)
	for {
		links, err := listLinks(handle)
		if err != nil {
			return false, err
		}
		tables, err := nft.Tables()
		if err != nil {
			return false, err
		}
		names := linkNames(links)
		if !slices.ContainsFunc(tables, func(table string) bool {
			name, ok := strings.CutPrefix(table, tablePrefix)
			return ok && names[name]
		}) {
			return true, nil
		}
		select {
		case <-time.After(removalInterval):
		case <-timeout:
			return false, nil
		case <-ctx.Done():
			return false, context.Cause(ctx)
		}
	}
}

// restore restores the state from before the first session.
func (h *Host) restore() error {
	state, err := readState(h.file)
	if err != nil {
		return err
	}
	for version, original := range state.Forwarding {
		if err := original.restore(version); err != nil {
			return fmt.Errorf("cannot restore the forwarding of IPv%d packets: %w", version, err)
		}
	}
	return h.file.Truncate(0)
}

// change calls a function in the network namespace of the host while no other session changes it.
func (h *Host) change(ctx context.Context, f func(*netlink.Handle) error) error {
	lock, err := sysutil.OpenLocked(ctx, h.lock)
	if err != nil {
		return err
	}
	defer lock.Close()
	return h.space.Do(func() error { return withNetlink(f) })
}

// undo is like change, but for the cleanup, which cannot be cancelled.
func (h *Host) undo(f func(*netlink.Handle) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), undoTimeout)
	defer cancel()
	if err := h.change(ctx, f); err != nil {
		return fmt.Errorf("cannot restore the network of the host: %w", err)
	}
	return nil
}

// checkPrivileges returns an error if the current process must not change the network. It tries to delete an interface
// that cannot exist.
func checkPrivileges(handle *netlink.Handle) error {
	err := handle.LinkDel(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: math.MaxInt32}})
	if errors.Is(err, unix.EPERM) {
		return errors.New("this requires root privileges")
	}
	return nil
}

// FirstLink describes the link between the host and the first set of a session.
type FirstLink struct {
	// Name is the name of the interface on the host. By default, it is generated.
	Name string
	// Set is the end in the set.
	Set End
	// Versions contains the IP versions of the link.
	Versions []Version
	// OutboundInterface is the interface through which the traffic leaves the host. By default, the routes of the host
	// apply.
	OutboundInterface string
}

// Connect creates a link between the host and the first set of a session. The host forwards the traffic of the set and
// hides its addresses. The pool provides the networks. Everything that belongs to the link is removed by the cleanup.
func (h *Host) Connect(ctx context.Context, first FirstLink, pool *Pool, cleanup *sysutil.Cleanup) (Link, error) {
	link := Link{Outer: End{Space: h.space}, Inner: first.Set}
	cleanup.Add(func() error { return h.removeLink(link.Outer.Name) })
	err := h.change(ctx, func(handle *netlink.Handle) (err error) {
		if first.Name, err = chooseName(handle, first.Name, "pallium"); err != nil {
			return err
		}
		link.Outer.Name = first.Name
		if link.Networks, err = chooseNetworks(handle, pool, first.Versions); err != nil {
			return err
		}
		if err := hostTable(first.Name, link.Networks).Load(); err != nil {
			return err
		}
		for _, version := range first.Versions {
			if err := h.enableForwarding(handle, version); err != nil {
				return fmt.Errorf("cannot enable the forwarding of IPv%d packets: %w", version, err)
			}
			if err := allow(first.Name, version, nft.Rule{nft.In(first.Name)}, nft.Rule{nft.Out(first.Name)}); err != nil {
				return err
			}
		}
		if first.OutboundInterface != "" {
			if err := routeThrough(handle, first.Name, first.OutboundInterface, first.Versions); err != nil {
				return err
			}
		}
		// The interface comes last, so that there is never any traffic without the rules.
		if err := link.create(); err != nil {
			return err
		}
		return link.configure()
	})
	if err != nil {
		return Link{}, fmt.Errorf("cannot connect the first namespace with the host: %w", err)
	}
	return link, nil
}

// enableForwarding enables forwarding for an IP version, unless it is already enabled.
func (h *Host) enableForwarding(handle *netlink.Handle, version Version) error {
	value, err := sysutil.ReadSysctl(forwardingParameter(version))
	if err != nil || value != "0" {
		return err
	}
	state, err := readState(h.file)
	if err != nil {
		return err
	}
	if state.Forwarding[version] == nil {
		if state.Forwarding[version], err = examineForwarding(handle, version); err != nil {
			return err
		}
		if err := writeState(h.file, state); err != nil {
			return err
		}
	}
	return state.Forwarding[version].enable(version)
}

// chooseName checks that there is no interface with the name. If the name is empty, chooseName returns an unused one,
// which consists of the given beginning and a number.
func chooseName(handle *netlink.Handle, name, beginning string) (string, error) {
	generated := name == ""
	for number := 0; ; number++ {
		if generated {
			name = fmt.Sprint(beginning, number)
		}
		_, found, err := findLink(handle, name)
		switch {
		case err != nil:
			return "", err
		case !found:
			return name, nil
		case !generated:
			return "", errDuplicate(name)
		}
	}
}

// chooseNetworks takes a network for each IP version from the pool. None of them is in use on the host.
func chooseNetworks(handle *netlink.Handle, pool *Pool, versions []Version) ([]netip.Prefix, error) {
	used, err := usedNetworks(handle)
	if err != nil {
		return nil, err
	}
	pool.used = append(pool.used, used...)
	return pool.takeAll(versions)
}

// removeLink removes a link and everything that belongs to it. There is nothing to do if it has not got a name.
func (h *Host) removeLink(name string) error {
	if name == "" {
		return nil
	}
	return h.undo(func(handle *netlink.Handle) error {
		link, found, err := findLink(handle, name)
		if err != nil {
			return err
		}
		if found {
			if err := handle.LinkDel(link); err != nil && !errors.Is(err, unix.ENODEV) {
				return fmt.Errorf("cannot remove the network interface %s: %w", name, err)
			}
		}
		return h.sweep(handle)
	})
}

// sweep removes everything that belongs to an interface of pallium that does not exist any more.
func (h *Host) sweep(handle *netlink.Handle) error {
	links, err := listLinks(handle)
	if err != nil {
		return err
	}
	names := linkNames(links)
	var errs []error
	for _, link := range links {
		// The routes through the bridge disappear together with it.
		if name, ok := strings.CutPrefix(link.Attrs().Alias, bridgeAlias); ok && !names[name] {
			errs = append(errs, handle.LinkDel(link))
		}
	}
	errs = append(errs, h.sweepPorts(handle, names))
	tables, err := nft.Tables()
	errs = append(errs, err)
	for _, table := range tables {
		if name, ok := strings.CutPrefix(table, tablePrefix); ok && !names[name] {
			errs = append(errs, nft.Delete(table))
		}
	}
	for _, version := range Versions() {
		chain := forwardChain(version)
		attached, err := chain.Attached(chainPrefix)
		errs = append(errs, err)
		for _, attachment := range attached {
			if !names[strings.TrimPrefix(attachment, chainPrefix)] {
				errs = append(errs, chain.Detach(attachment))
			}
		}
		errs = append(errs, sweepRules(handle, version, names))
	}
	return errors.Join(errs...)
}

// sweepRules removes the routing rules of pallium that do not have a purpose any more, together with their tables.
func sweepRules(handle *netlink.Handle, version Version, links map[string]bool) error {
	rules, err := listRules(handle, version)
	if err != nil {
		return err
	}
	var errs []error
	for _, rule := range rules {
		ofBridge := rule.IifName == "" || rule.IifName == loopback
		if rule.Protocol != protocol || !ofBridge && links[rule.IifName] {
			continue
		}
		routes, err := listRoutes(handle, version, rule.Table)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if ofBridge && len(routes) > 0 {
			continue // The routes disappear together with the bridge.
		}
		for _, route := range routes {
			errs = append(errs, handle.RouteDel(&route))
		}
		errs = append(errs, handle.RuleDel(&rule))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("cannot remove IPv%d routing rules: %w", version, err)
	}
	return nil
}
