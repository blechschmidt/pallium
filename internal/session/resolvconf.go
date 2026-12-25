package session

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"slices"

	"github.com/blechschmidt/pallium/internal/dns"
)

// resolvedPath is the path of a file in which systemd-resolved lists the DNS servers that it uses itself.
const resolvedPath = "/run/systemd/resolve/resolv.conf"

// hostResolvConf returns the content of resolv.conf for namespaces that use the DNS servers of the host. If there is no
// such file, the result is nil.
func hostResolvConf() ([]byte, error) {
	return findResolvConf(dns.ResolvConfPath, resolvedPath)
}

// findResolvConf returns the content of the first file, unless all of its servers can only be used on the host. In this
// case, it prefers the second one.
func findResolvConf(path, alternative string) ([]byte, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	servers := dns.ParseResolvConf(content)
	if len(servers) == 0 || slices.ContainsFunc(servers, isReachable) {
		return content, nil
	}
	if other, err := os.ReadFile(alternative); err == nil && slices.ContainsFunc(dns.ParseResolvConf(other), isReachable) {
		return other, nil
	}
	slog.Warn("Programs may be unable to look up names, because the DNS server of the system only answers the system itself. "+
		"Set another one with the property \"dns\" of a hop.", "server", servers[0])
	return content, nil
}

func isReachable(server netip.Addr) bool { return !dns.IsLocal(server) }
