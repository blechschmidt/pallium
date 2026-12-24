package network

import (
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"

	"github.com/blechschmidt/pallium/internal/nft"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// forwardingParameter returns the name of the kernel parameter that enables forwarding for all interfaces.
func forwardingParameter(version Version) string {
	if version == IPv4 {
		return "net/ipv4/ip_forward"
	}
	return "net/ipv6/conf/all/forwarding"
}

// forwardChain returns the chain with the firewall rules of the host for forwarded packets.
func forwardChain(version Version) nft.SharedChain {
	if version == IPv4 {
		return nft.ForwardIPv4
	}
	return nft.ForwardIPv6
}

// forwarding describes the host as it was before pallium has enabled forwarding for an IP version.
type forwarding struct {
	// Parameters contains the values of all kernel parameters that change. If the global one is set, the kernel overwrites
	// the individual ones of the interfaces, and some others.
	Parameters map[string]string
	// LRO contains the interfaces with large receive offload, which the kernel disables for good.
	LRO []string
	// Table says whether the table of iptables existed, and Policy is the policy of its chain FORWARD.
	Table  bool
	Policy nft.Policy
	// Rules contains the number of rules for forwarded packets in each chain.
	Rules map[string]int
}

// examineForwarding returns the current state of the host.
func examineForwarding(handle *netlink.Handle, version Version) (*forwarding, error) {
	f := &forwarding{Parameters: make(map[string]string)}
	patterns := []string{"net/ipv4/ip_forward", "net/ipv4/conf/*/forwarding", "net/ipv4/conf/all/accept_redirects"}
	if version == IPv6 {
		patterns = []string{"net/ipv6/conf/*/forwarding", "net/ipv6/conf/*/accept_ra"}
	}
	for _, pattern := range patterns {
		values, err := sysutil.ReadSysctls(pattern)
		if err != nil {
			return nil, err
		}
		maps.Copy(f.Parameters, values)
	}
	links, err := listLinks(handle)
	if err != nil {
		return nil, err
	}
	for _, link := range links {
		if name := link.Attrs().Name; hasLRO(name) {
			f.LRO = append(f.LRO, name)
		}
	}
	chain, err := forwardChain(version).State()
	if err != nil {
		return nil, err
	}
	f.Table, f.Policy = chain.Table, chain.Policy
	f.Rules, err = forwardChain(version).Rules()
	return f, err
}

// enable enables forwarding. The host must not become a router for everybody who can reach it, so all packets are
// dropped that no rule accepts.
func (f *forwarding) enable(version Version) error {
	if f.Policy != nft.PolicyDrop {
		if err := forwardChain(version).SetPolicy(nft.PolicyDrop); err != nil {
			return err
		}
	}
	if version == IPv4 {
		return sysutil.WriteSysctl(forwardingParameter(version), "1")
	}
	// For IPv6, the parameter of an interface does not control whether the kernel forwards packets, but whether the
	// interface behaves like that of a router. Routers do not learn their routes from others. So that the host does not
	// lose its default route, all interfaces get their original parameters again. While the global parameter changes, only
	// the value 2 keeps the kernel from deleting the routes that it has already learned.
	for name, value := range f.Parameters {
		if strings.HasSuffix(name, "/accept_ra") && value == "1" {
			if err := writeIfPresent(name, "2"); err != nil {
				return err
			}
		}
	}
	err := sysutil.WriteSysctl(forwardingParameter(version), "1")
	return errors.Join(err, f.restoreParameters(forwardingParameter(version)))
}

// restore undoes enable, unless another program needs forwarding now.
func (f *forwarding) restore(version Version) error {
	chain := forwardChain(version)
	rules, err := chain.Rules()
	if err != nil {
		return err
	}
	// For example, Docker adds rules when it starts. It would not notice that forwarding does not work any more. The policy
	// remains as well, which is what these programs do if they have to enable forwarding themselves.
	for name, number := range rules {
		if number > f.Rules[name] {
			return nil
		}
	}
	// First the global parameter, because it overwrites the others. If this fails, the policy has to remain.
	parameter := forwardingParameter(version)
	if err := sysutil.WriteSysctl(parameter, f.Parameters[parameter]); err != nil {
		return err
	}
	errs := []error{f.restoreParameters("")}
	for _, name := range f.LRO {
		errs = append(errs, restoreLRO(name))
	}
	if f.Policy == "" {
		errs = append(errs, chain.Remove(!f.Table))
	} else {
		state, err := chain.State()
		if err == nil && state.Policy != "" && state.Policy != f.Policy {
			err = chain.SetPolicy(f.Policy)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// restoreParameters restores all kernel parameters except for the given one. It ignores those of interfaces that do not
// exist any more.
func (f *forwarding) restoreParameters(except string) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(f.Parameters)) {
		if name != except {
			errs = append(errs, writeIfPresent(name, f.Parameters[name]))
		}
	}
	return errors.Join(errs...)
}

// writeIfPresent sets a kernel parameter if it exists and has another value.
func writeIfPresent(name, value string) error {
	current, err := sysutil.ReadSysctl(name)
	if err == nil && current != value {
		err = sysutil.WriteSysctl(name, value)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// restoreLRO activates large receive offload again, unless the interface does not exist any more.
func restoreLRO(name string) error {
	return withNetlink(func(handle *netlink.Handle) error {
		_, found, err := findLink(handle, name)
		if err != nil || !found || hasLRO(name) {
			return err
		}
		return enableLRO(name)
	})
}

// allow lets the firewall of the host accept the packets that match one of the conditions. If there is no chain FORWARD,
// the firewall accepts everything.
func allow(name string, version Version, conditions ...nft.Rule) error {
	chain := forwardChain(version)
	state, err := chain.State()
	if err != nil || state.Policy == "" {
		return err
	}
	rules := make([]nft.Rule, len(conditions))
	for i, condition := range conditions {
		rules[i] = append(slices.Clone(condition), nft.Counter(), nft.Accept())
	}
	return chain.Attach(chainPrefix+name, rules...)
}
