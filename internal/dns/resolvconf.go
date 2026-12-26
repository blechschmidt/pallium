package dns

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// ResolvConfPath is the path of the file that tells programs which name servers to use.
const ResolvConfPath = "/etc/resolv.conf"

// ParseResolvConf returns the addresses of the name servers in a resolv.conf file. Other settings and invalid lines are
// ignored, as the C library does.
func ParseResolvConf(content []byte) []netip.Addr {
	var servers []netip.Addr
	for line := range bytes.Lines(content) {
		fields := strings.Fields(string(line))
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if server, err := netip.ParseAddr(fields[1]); err == nil {
			servers = append(servers, server)
		}
	}
	return servers
}

// FormatResolvConf returns a resolv.conf file with the given name servers. Without any, the file is empty, but not nil.
func FormatResolvConf(servers []netip.Addr) []byte {
	content := []byte{}
	for _, server := range servers {
		content = fmt.Appendf(content, "nameserver %s\n", server)
	}
	return content
}

// ReplaceServers replaces the name servers in a resolv.conf file. The other settings remain. The result is never nil.
func ReplaceServers(content []byte, servers ...netip.Addr) []byte {
	result := []byte{}
	for line := range bytes.Lines(content) {
		if fields := bytes.Fields(line); len(fields) == 0 || string(fields[0]) != "nameserver" {
			result = append(bytes.TrimSuffix(append(result, line...), []byte("\n")), '\n')
		}
	}
	return append(result, FormatResolvConf(servers)...)
}

// ParseOpenVPNOptions returns the addresses of the name servers that an OpenVPN server has sent. OpenVPN passes its
// options to scripts as environment variables, for example foreign_option_1=dhcp-option DNS 10.0.0.1.
func ParseOpenVPNOptions(environment []string) []netip.Addr {
	type option struct {
		number string
		server netip.Addr
	}
	var options []option
	for _, variable := range environment {
		name, value, _ := strings.Cut(variable, "=")
		number, ok := strings.CutPrefix(name, "foreign_option_")
		fields := strings.Fields(value)
		if !ok || len(fields) < 3 || fields[0] != "dhcp-option" || fields[1] != "DNS" && fields[1] != "DNS6" {
			continue
		}
		if server, err := netip.ParseAddr(fields[2]); err == nil {
			options = append(options, option{number, server})
		}
	}
	// The order of environment variables is not defined, but programs prefer the first name server. A shorter number is a
	// smaller one.
	slices.SortStableFunc(options, func(a, b option) int {
		if len(a.number) != len(b.number) {
			return len(a.number) - len(b.number)
		}
		return strings.Compare(a.number, b.number)
	})
	var servers []netip.Addr
	for _, o := range options {
		servers = append(servers, o.server)
	}
	return servers
}
