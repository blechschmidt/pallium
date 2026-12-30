package services

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"strings"
)

const httpProxyPort = 3128

// HTTPProxyServer is an HTTP proxy (Squid) that requires a password. It allows the method CONNECT for all ports.
type HTTPProxyServer struct {
	Addresses
	Port uint16 `json:"port"`
	Credentials
}

func newHTTPProxyServer() *HTTPProxyServer {
	return &HTTPProxyServer{Addresses: httpProxyAddresses, Port: httpProxyPort, Credentials: newCredentials()}
}

// squidConfig is the configuration of the proxy. It stores nothing and does not tell web servers who its clients are.
const squidConfig = `http_port {{port}}
auth_param basic program /usr/lib/squid/basic_ncsa_auth {{directory}}/passwords
auth_param basic children 1 startup=1 idle=1
acl authenticated proxy_auth REQUIRED
http_access allow authenticated
http_access deny all
cache deny all
cache_mem 8 MB
dns_nameservers {{dns}}
visible_hostname {{name}}
via off
forwarded_for delete
pid_filename none
access_log stdio:{{directory}}/http-proxy-access.log
cache_log {{directory}}/http-proxy-cache.log
coredump_dir none
shutdown_lifetime 0 seconds
pinger_enable off
netdb_filename none
`

func (s *HTTPProxyServer) start(ctx context.Context, l *Lab) error {
	m, err := l.addServer("http-proxy", s.Addresses)
	if err != nil {
		return err
	}
	directory, err := l.addDirectory("http-proxy")
	if err != nil {
		return err
	}
	if err := giveTo("proxy", directory); err != nil { // Squid writes its logs as this user.
		return err
	}
	passwords, err := m.run(ctx, s.Password, "htpasswd", "-n", "-i", "-B", s.Username)
	if err != nil {
		return err
	}
	if _, err := l.writeFile("http-proxy/passwords", passwords, 0o644); err != nil {
		return err
	}
	config, err := l.writeFile("http-proxy/squid.conf", strings.NewReplacer(
		"{{port}}", strconv.Itoa(int(s.Port)), "{{directory}}", directory, "{{dns}}", l.DNS.Public.IPv4.String(),
		"{{name}}", httpProxyName,
	).Replace(squidConfig), 0o644)
	if err != nil {
		return err
	}
	daemon, err := l.startDaemon(m, "http-proxy", "squid", "-N", "-f", config)
	if err != nil {
		return err
	}
	return daemon.waitUntil(ctx, func(ctx context.Context) error {
		return l.router.expectAddress(ctx, s.IPv4, "http://"+WebIPv4Name, "--proxy", s.url(s.IPv4))
	})
}

// giveTo changes the owner of a file or directory.
func giveTo(name, path string) error {
	account, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return err
	}
	return os.Chown(path, uid, gid)
}

func (s *HTTPProxyServer) url(address netip.Addr) string {
	return proxyURL("http", address, s.Port, s.Credentials)
}

func (s *HTTPProxyServer) prepareClient(*Lab, *Machine) error { return nil }

func (s *HTTPProxyServer) check(ctx context.Context, l *Lab, client *Machine) error {
	for _, address := range s.All() {
		if err := client.expectAddresses(ctx, s.Addresses, "--proxy", s.url(address)); err != nil {
			return err
		}
	}
	// pallium uses the method CONNECT for everything. Without this option, curl uses it only for HTTPS.
	if err := client.expectAddresses(ctx, s.Addresses, "--proxytunnel", "--proxy", s.url(s.IPv4)); err != nil {
		return err
	}
	if err := client.expectDownload(ctx, "--proxy", s.url(s.IPv4)); err != nil {
		return err
	}
	for _, login := range []Credentials{{s.Username, "wrong"}, {}} {
		proxy := proxyURL("http", s.IPv4, s.Port, login)
		args := []string{"--proxytunnel", "--proxy", proxy, "--write-out", "%{http_connect}", "http://" + WebName}
		status, err := client.curl(ctx, args...)
		if err == nil || status != fmt.Sprint(http.StatusProxyAuthRequired) {
			return fmt.Errorf("the proxy answers with the status %q to %+v (%v)", status, login, err)
		}
	}
	return nil
}
