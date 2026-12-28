package session

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/tunnel"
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
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, netip.Addr{}, err
	}
	servers := dns.ParseResolvConf(content)
	if slices.ContainsFunc(servers, isReachable) {
		return content, netip.Addr{}, nil
	}
	if other, err := os.ReadFile(alternative); err == nil && slices.ContainsFunc(dns.ParseResolvConf(other), isReachable) {
		return other, netip.Addr{}, nil
	}
	if len(servers) == 0 {
		return content, loopbackIPv4, nil // The C library uses this one, even if there is no file.
	}
	local = servers[0]
	if local.IsUnspecified() { // This is another notation for the loopback address.
		local = map[bool]netip.Addr{true: loopbackIPv4, false: netip.IPv6Loopback()}[local.Is4()]
	}
	return content, local, nil
}

func isReachable(server netip.Addr) bool { return !dns.IsLocal(server) }

// provider is a hop whose DNS servers the following ones use, up to the next one with servers of its own. A VPN can get others
// while the session runs, for example when it connects again.
type provider struct {
	hop int
	// ownServer contains the addresses of the DNS server that belongs to the session. It answers only this hop.
	ownServer []netip.Addr

	mu sync.Mutex
	// users contains the hops that use the servers.
	users []*serverUser
	// preparations contains functions of these hops that need to know the servers first.
	preparations []func(servers ...netip.Addr) error
	// changed is the file /etc/resolv.conf for them if the servers have changed since the start of the hop.
	changed []byte
}

// serverUser is a hop that uses the servers of a provider.
type serverUser struct {
	namespaceFiles
	// resolvConf is the file /etc/resolv.conf as pallium has written it.
	resolvConf []byte
}

// namespaceFiles is the part of [netns.Namespace] that a provider needs.
type namespaceFiles interface {
	ReadFile(ctx context.Context, path string) ([]byte, error)
	ReplaceFiles(ctx context.Context, files map[string]netns.File) error
	Done() <-chan struct{}
}

// usable leaves out the DNS servers that only answer the hop itself, the previous one or the host. They cannot be reached
// through a tunnel.
func (p *provider) usable(servers tunnel.Servers) tunnel.Servers {
	servers.DNS = slices.DeleteFunc(slices.Clone(servers.DNS), func(server netip.Addr) bool {
		return dns.IsLocal(server) || slices.Contains(p.ownServer, server)
	})
	return servers
}

// addUser makes sure that a new set of namespaces gets to know about changes of the servers. The last argument is the content of its
// file /etc/resolv.conf.
func (p *provider) addUser(ctx context.Context, set namespaceFiles, resolvConf []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	user := &serverUser{set, resolvConf}
	p.users = append(p.users, user)
	if p.changed == nil {
		return nil
	}
	return user.replace(ctx, p.changed)
}

func (u *serverUser) replace(ctx context.Context, resolvConf []byte) error {
	if err := u.ReplaceFiles(ctx, resolvConfFile(resolvConf)); err != nil {
		return err // The next update compares the file with the old content.
	}
	u.resolvConf = resolvConf
	return nil
}

// update replaces the file /etc/resolv.conf, unless a program in the namespaces has changed it. For example, the script of a VPN has
// written the servers of its own network into the file. The next hop uses them as well, so it would also get the wrong ones.
func (u *serverUser) update(ctx context.Context, resolvConf []byte) error {
	current, err := u.ReadFile(ctx, dns.ResolvConfPath)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !bytes.Equal(current, u.resolvConf) {
		return nil
	}
	if err != nil {
		return err
	}
	return u.replace(ctx, resolvConf)
}

// follow calls a function whenever there are other servers, before the users get to know them. If nobody provides the servers, they
// do not change.
func (p *provider) follow(prepare func(servers ...netip.Addr) error) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.preparations = append(p.preparations, prepare)
	if p.changed == nil {
		return nil
	}
	return prepare(dns.ParseResolvConf(p.changed)...)
}

// change makes all users use other servers, except for those that have their own ones.
func (p *provider) change(servers tunnel.Servers) {
	servers = p.usable(servers)
	if len(servers.DNS) == 0 {
		return // The old ones may work again.
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	slog.Debug("the DNS servers of a hop have changed", "hop", p.hop, "servers", servers.DNS)
	p.changed = formatServers(servers)
	for _, prepare := range p.preparations {
		if err := prepare(servers.DNS...); err != nil { // Usually, the session ends.
			slog.Debug("A hop may be unable to connect again, because it cannot reach its new DNS servers.", "error", err)
		}
	}
	for _, user := range p.users {
		if err := user.update(context.Background(), p.changed); err != nil {
			select {
			case <-user.Done():
			default:
				slog.Warn("Programs may be unable to look up names, because they do not use the new DNS servers of a hop.", "hop", p.hop,
					"error", err)
			}
		}
	}
}

// formatServers returns the content of /etc/resolv.conf for the hops behind a tunnel.
func formatServers(servers tunnel.Servers) []byte {
	return dns.ReplaceServers(servers.ResolvConf, servers.DNS...)
}

// resolvConfFile returns the file /etc/resolv.conf for namespaces. All users have to be able to read it.
func resolvConfFile(content []byte) map[string]netns.File {
	return map[string]netns.File{dns.ResolvConfPath: {Content: content, Mode: 0o644}}
}
