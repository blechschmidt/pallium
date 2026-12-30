package hops

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/blechschmidt/pallium/internal/jsonconf"
	"github.com/blechschmidt/pallium/internal/netaddr"
)

const (
	defaultSOCKSPort    = 1080
	defaultHTTPPort     = 3128
	defaultSOCKSVersion = 5

	// maximumCredential is the length in bytes that SOCKS 5 permits for a username and for a password.
	maximumCredential = 255
)

// Proxy contains the options that SOCKS and HTTP proxies have in common.
type Proxy struct {
	// Address is the IP address and the port of the proxy. It is required, but port 0 stands for the default port.
	Address netip.AddrPort
	// Username and Password are sent to the proxy unless they are empty.
	Username string
	Password string
	// Tun2socks is the path of the tun2socks program. The default is the one that is installed.
	Tun2socks string
}

func (p *Proxy) properties() jsonconf.Properties {
	return jsonconf.Properties{
		"address":        jsonconf.Set(&p.Address, readServer),
		"username":       jsonconf.Set(&p.Username, jsonconf.Nullable(jsonconf.Value.Text)),
		"password":       jsonconf.Set(&p.Password, jsonconf.Nullable(jsonconf.Value.Text)),
		"tun2socks_path": jsonconf.Set(&p.Tun2socks, jsonconf.Value.NonEmptyText),
	}
}

// completeProxy returns a copy with a port, or an error if a field is invalid.
func (p Proxy) completeProxy(at jsonconf.Location, defaultPort uint16) (Proxy, error) {
	addressErr := checkRequired(at, "address", p.Address.Addr().IsValid())
	p.Address = withDefaultPort(p.Address, defaultPort)
	var passwordErr error
	if p.Password != "" && p.Username == "" {
		passwordErr = at.Property("password").Errorf("requires a username")
	}
	return p, errors.Join(addressErr, passwordErr)
}

// readServer reads the address of a server.
func readServer(v jsonconf.Value) (netip.AddrPort, error) {
	text, err := v.Text()
	if err != nil {
		return netip.AddrPort{}, err
	}
	server, err := netaddr.ParseEndpoint(text)
	if err != nil {
		return netip.AddrPort{}, v.At.Errorf("the server must have the format <ip>[:<port>]: %w", err)
	}
	return server, nil
}

// SOCKS is a hop that connects to a SOCKS proxy.
type SOCKS struct {
	Options
	// Proxy is the server. Its default port is 1080.
	Proxy

	// Version is the version of the protocol: 4 or 5, which is the default.
	Version int
}

// Type implements [Hop].
func (*SOCKS) Type() string { return "socks" }

// Servers implements [Hop].
func (h *SOCKS) Servers() []netip.Addr { return []netip.Addr{h.Address.Addr()} }

func (h *SOCKS) read(v jsonconf.Value) error {
	properties := h.properties()
	properties["version"] = jsonconf.Set(&h.Version, func(v jsonconf.Value) (int, error) {
		version, err := v.Int()
		if err == nil {
			err = checkSOCKSVersion(v.At, version)
		}
		return version, err
	})
	return h.readProperties(v, properties)
}

func (h *SOCKS) complete(at jsonconf.Location) (Hop, error) {
	hop := *h
	if hop.Version == 0 {
		hop.Version = defaultSOCKSVersion
	}
	var optionsErr, proxyErr error
	hop.Options, optionsErr = h.completeOptions(at)
	hop.Proxy, proxyErr = h.completeProxy(at, defaultSOCKSPort)
	return &hop, errors.Join(optionsErr, proxyErr, checkSOCKSVersion(at.Property("version"), hop.Version), hop.checkCredentials(at))
}

// checkCredentials returns an error if the protocol cannot transmit the username or the password.
func (h *SOCKS) checkCredentials(at jsonconf.Location) error {
	username, password := at.Property("username"), at.Property("password")
	var errs []error
	if h.Version == 4 {
		if strings.Contains(h.Username, "\x00") {
			errs = append(errs, username.Errorf("must not contain null characters"))
		}
		if h.Password != "" {
			errs = append(errs, password.Errorf("requires version 5 of the protocol"))
		}
		return errors.Join(errs...)
	}
	if len(h.Username) > maximumCredential {
		errs = append(errs, username.Errorf("must not be longer than %d bytes", maximumCredential))
	}
	if len(h.Password) > maximumCredential {
		errs = append(errs, password.Errorf("must not be longer than %d bytes", maximumCredential))
	}
	return errors.Join(errs...)
}

func checkSOCKSVersion(at jsonconf.Location, version int) error {
	if version != 4 && version != 5 {
		return at.Errorf("must be 4 or 5")
	}
	return nil
}

// HTTP is a hop that connects to an HTTP proxy with the CONNECT method.
type HTTP struct {
	Options
	// Proxy is the server. Its default port is 3128.
	Proxy
}

// Type implements [Hop].
func (*HTTP) Type() string { return "http" }

// Servers implements [Hop].
func (h *HTTP) Servers() []netip.Addr { return []netip.Addr{h.Address.Addr()} }

func (h *HTTP) read(v jsonconf.Value) error {
	return h.readProperties(v, h.properties())
}

func (h *HTTP) complete(at jsonconf.Location) (Hop, error) {
	hop := *h
	var optionsErr, proxyErr error
	hop.Options, optionsErr = h.completeOptions(at)
	hop.Proxy, proxyErr = h.completeProxy(at, defaultHTTPPort)
	var usernameErr error
	if strings.Contains(h.Username, ":") {
		usernameErr = at.Property("username").Errorf("must not contain a colon, which separates the username from the password")
	}
	return &hop, errors.Join(optionsErr, proxyErr, usernameErr)
}
