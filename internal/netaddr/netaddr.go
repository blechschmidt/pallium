// Package netaddr parses the addresses, ports, networks and interface names that users specify, and calculates with
// networks.
package netaddr

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"
)

// ParseAddress parses an IP address without a zone.
func ParseAddress(text string) (netip.Addr, error) {
	address, err := netip.ParseAddr(text)
	switch {
	case err != nil:
		return netip.Addr{}, fmt.Errorf("%q is not an IP address", text)
	case address.Zone() != "":
		return netip.Addr{}, fmt.Errorf("the address %s must not have a zone", text)
	}
	return address, nil
}

// ParsePort parses a port number between 1 and 65535.
func ParsePort(text string) (uint16, error) {
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil || port == 0 {
		return 0, fmt.Errorf("%q is not a port number between 1 and 65535", text)
	}
	return uint16(port), nil
}

// ParseEndpoint parses an IP address with an optional port, such as 192.0.2.1:1080 or [2001:db8::1]:1080. The port of
// the result is 0 if it is missing.
func ParseEndpoint(text string) (netip.AddrPort, error) {
	host, port, hasPort := strings.TrimSpace(text), "", false
	if inner, rest, ok := strings.Cut(host, "]"); ok && strings.HasPrefix(inner, "[") {
		host = inner[1:]
		port, hasPort = strings.CutPrefix(rest, ":")
		if !strings.Contains(host, ":") || rest != "" && !hasPort {
			return netip.AddrPort{}, errors.New("the only valid format with brackets is [<IPv6 address>]:<port>")
		}
	} else if strings.Count(host, ":") == 1 { // Without brackets, an IPv6 address cannot have a port.
		host, port, hasPort = strings.Cut(host, ":")
	}
	address, err := ParseAddress(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	var number uint16
	if hasPort {
		number, err = ParsePort(port)
	}
	return netip.AddrPortFrom(address, number), err
}

// ParseNetwork parses an IP network in CIDR notation, such as 10.0.0.0/8, or a single IP address.
func ParseNetwork(text string) (netip.Prefix, error) {
	if !strings.Contains(text, "/") {
		address, err := ParseAddress(text)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	network, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP network in CIDR notation, such as 10.0.0.0/8", text)
	}
	return network, CheckNetwork(network)
}

// CheckNetwork returns an error unless the network is valid and its address is the first one of the network.
func CheckNetwork(network netip.Prefix) error {
	if !network.IsValid() {
		return errors.New("the network is invalid")
	}
	if first := network.Masked(); network != first {
		return fmt.Errorf("%s is not the address of a network; the network that contains it is %s", network, first)
	}
	return nil
}

// CheckInterfaceName returns an error unless Linux accepts the name for a network interface.
func CheckInterfaceName(name string) error {
	invalid := func(r rune) bool { return r == '/' || r == ':' || r == 0 || unicode.IsSpace(r) }
	switch {
	case name == "" || len(name) >= unix.IFNAMSIZ:
		return fmt.Errorf("the interface name %q must have between 1 and %d bytes", name, unix.IFNAMSIZ-1)
	case name == "." || name == ".." || strings.ContainsFunc(name, invalid):
		return fmt.Errorf("%q is not a valid interface name", name)
	}
	return nil
}

// Minimize sorts networks and removes those that are part of another one.
func Minimize(networks []netip.Prefix) []netip.Prefix {
	sorted := slices.Clone(networks)
	// A network comes after all those that contain it.
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	var result []netip.Prefix
	for _, network := range sorted {
		if len(result) == 0 || !result[len(result)-1].Overlaps(network) {
			result = append(result, network)
		}
	}
	return result
}

// Intersect returns the networks that contain exactly the addresses that both lists contain.
func Intersect(a, b []netip.Prefix) []netip.Prefix {
	var result []netip.Prefix
	for _, first := range a {
		for _, second := range b {
			switch { // Two networks can only overlap if one of them contains the other one.
			case !first.Overlaps(second):
			case first.Bits() > second.Bits():
				result = append(result, first)
			default:
				result = append(result, second)
			}
		}
	}
	return Minimize(result)
}

// Last returns the last address of a network.
func Last(network netip.Prefix) netip.Addr {
	address := network.Masked().Addr().AsSlice()
	for i := range address {
		if host := min(8*(i+1)-network.Bits(), 8); host > 0 {
			address[i] |= 1<<host - 1
		}
	}
	last, _ := netip.AddrFromSlice(address)
	return last
}
