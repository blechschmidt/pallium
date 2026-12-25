package session

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"slices"

	"github.com/blechschmidt/pallium/internal/dns"
)

// resolvedPath is the path of a file in which systemd-resolved lists the DNS servers that it uses itself.
const resolvedPath = "/run/systemd/resolve/resolv.conf"

var loopbackIPv4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// hostResolvConf returns the content of resolv.conf for namespaces that use the DNS servers of the host. If there is no
// such file, the content is nil. If all of these servers only answer the host itself, the local server is the first one,
// and otherwise it is invalid.
func hostResolvConf() (content []byte, local netip.Addr, err error) {
	return findResolvConf(dns.ResolvConfPath, resolvedPath)
}

// findResolvConf returns the content of the first file, unless all of its servers only answer the host itself. In this
// case, it prefers the second one.
func findResolvConf(path, alternative string) (content []byte, local netip.Addr, err error) {
	content, err = os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, netip.Addr{}, nil
	}
	if err != nil {
		return nil, netip.Addr{}, err
	}
	servers := dns.ParseResolvConf(content)
	if len(servers) == 0 || slices.ContainsFunc(servers, isReachable) {
		return content, netip.Addr{}, nil
	}
	if other, err := os.ReadFile(alternative); err == nil && slices.ContainsFunc(dns.ParseResolvConf(other), isReachable) {
		return other, netip.Addr{}, nil
	}
	local = servers[0]
	if local.IsUnspecified() { // This is another notation for the loopback address.
		local = map[bool]netip.Addr{true: loopbackIPv4, false: netip.IPv6Loopback()}[local.Is4()]
	}
	return content, local, nil
}

func isReachable(server netip.Addr) bool { return !dns.IsLocal(server) }
