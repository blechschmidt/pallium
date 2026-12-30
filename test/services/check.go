package services

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// downloadSize is large enough for many full packets. A tunnel that does not transport packets of the maximum size only
// fails with such downloads.
const downloadSize = 1 << 20

// curl requests a URL and returns the response.
func (m *Machine) curl(ctx context.Context, args ...string) (string, error) {
	return m.run(ctx, "", "curl", append([]string{"--silent", "--show-error", "--fail", "--max-time", "30"}, args...)...)
}

// proxyURL returns the address of a proxy in the format of curl.
func proxyURL(scheme string, address netip.Addr, port uint16, login Credentials) string {
	proxy := url.URL{Scheme: scheme, Host: netip.AddrPortFrom(address, port).String()}
	if login != (Credentials{}) {
		proxy.User = url.UserPassword(login.Username, login.Password)
	}
	return proxy.String()
}

// expectAddress checks which address the web server sees when curl requests a URL with the given options.
func (m *Machine) expectAddress(ctx context.Context, want netip.Addr, url string, options ...string) error {
	got, err := m.curl(ctx, append(options, url)...)
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	if got != want.String() {
		return fmt.Errorf("%s sees the address %q, want %s", url, got, want)
	}
	return nil
}

// expectAddresses does the same over IPv4 and IPv6, and with and without encryption.
func (m *Machine) expectAddresses(ctx context.Context, want Addresses, options ...string) error {
	for _, scheme := range []string{"http://", "https://"} {
		if err := m.expectAddress(ctx, want.IPv4, scheme+WebIPv4Name, options...); err != nil {
			return err
		}
		if err := m.expectAddress(ctx, want.IPv6, scheme+WebIPv6Name, options...); err != nil {
			return err
		}
	}
	return nil
}

// expectDownload checks that a large response arrives completely.
func (m *Machine) expectDownload(ctx context.Context, options ...string) error {
	url := fmt.Sprintf("https://%s/download/%d", WebName, downloadSize)
	got, err := m.curl(ctx, append(options, "--output", "/dev/null", "--write-out", "%{size_download}", url)...)
	if err == nil && got != fmt.Sprint(downloadSize) {
		err = fmt.Errorf("received %s of %d bytes", got, downloadSize)
	}
	return err
}

// expectResolver checks that a DNS server answers over UDP and TCP.
func (m *Machine) expectResolver(ctx context.Context, server netip.Addr) error {
	recordType := "A"
	if server.Is6() {
		recordType = "AAAA"
	}
	for _, protocol := range []string{"+notcp", "+tcp"} {
		out, err := m.run(ctx, "", "dig", "+short", protocol, "@"+server.String(), ResolverName, recordType)
		if err != nil {
			return err
		}
		if got := strings.TrimSpace(out); got != server.String() {
			return fmt.Errorf("the DNS server %s has answered %q (dig %s)", server, got, protocol)
		}
	}
	return nil
}

// expectVPN checks that the machine uses the internet through a VPN server and can reach the DNS server in the VPN.
func (m *Machine) expectVPN(ctx context.Context, server, resolver Addresses) error {
	if err := m.expectAddresses(ctx, server); err != nil {
		return err
	}
	if err := m.expectDownload(ctx); err != nil {
		return err
	}
	for _, address := range resolver.All() {
		if err := m.expectResolver(ctx, address); err != nil {
			return err
		}
	}
	return nil
}

// newDNSQuery returns a message that asks for the records of a name.
func newDNSQuery(name string, recordType dnsmessage.Type) ([]byte, error) {
	parsed, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: parsed, Type: recordType, Class: dnsmessage.ClassINET}},
	}
	return message.Pack()
}

// expectRejection checks that a login without the right password has failed for this reason. The error must contain the
// text.
func expectRejection(err error, text string) error {
	switch {
	case err == nil:
		return errors.New("the server does not check the password")
	case !strings.Contains(err.Error(), text):
		return fmt.Errorf("the login without the right password has failed for another reason: %w", err)
	default:
		return nil
	}
}
