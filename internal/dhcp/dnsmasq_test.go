package dhcp

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/network"
)

func TestDnsmasqConfig(t *testing.T) {
	const (
		common             = "interface=gw0\nbind-dynamic\nexcept-interface=lo\ndhcp-authoritative\nleasefile-ro\npid-file\nlog-facility=-\nno-hosts\n"
		ipv4               = "dhcp-range=10.112.108.3,10.112.108.14,255.255.255.240,12h\ndhcp-option=option:router,10.112.108.1\n"
		ipv6               = "enable-ra\ndhcp-range=fd70:616c:6c69::,ra-stateless,64\n"
		network4, network6 = "10.112.108.0/28", "fd70:616c:6c69::/64"
	)
	for _, test := range []struct{ name, networks, dns, want string }{
		{"IPv4", network4, "192.0.2.53", common + "port=0\n" + ipv4 + "dhcp-option=option:dns-server,192.0.2.53\n"},
		{"IPv6", network6, "2001:db8::53", common + "port=0\n" + ipv6 + "dhcp-option=option6:dns-server,[2001:db8::53]\n"},
		{"both", network4 + " " + network6, "192.0.2.53 2001:db8::53 192.0.2.54 2001:db8::54",
			common + "port=0\n" + ipv4 + "dhcp-option=option:dns-server,192.0.2.53,192.0.2.54\n" +
				ipv6 + "dhcp-option=option6:dns-server,[2001:db8::53],[2001:db8::54]\n"},
		// The Python version writes the server into the option for IPv4, so that dnsmasq does not start.
		{"IPv6 server without an IPv6 network", network4, "192.0.2.53 2001:db8::53",
			common + "port=0\n" + ipv4 + "dhcp-option=option:dns-server,192.0.2.53\n"},
		// In all other cases, dnsmasq is the DNS server.
		{"no server", network4 + " " + network6, "", common + ipv4 + ipv6},
		{"server in the set", network4 + " " + network6, "192.0.2.53 127.0.0.53", common + ipv4 + ipv6},
		{"IPv6 server in the set", network4, "192.0.2.53 ::1", common + ipv4},
		{"link-local server", network6, "fe80::1%gw0", common + ipv6},
		{"unspecified address", network4, "0.0.0.0", common + ipv4},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := Config{Program: "dnsmasq", Link: network.Link{Outer: network.End{Name: "gw0"}}}
			for _, text := range strings.Fields(test.networks) {
				config.Link.Networks = append(config.Link.Networks, netip.MustParsePrefix(text))
			}
			for _, text := range strings.Fields(test.dns) {
				config.DNS = append(config.DNS, netip.MustParseAddr(text))
			}
			if got := config.String(); got != test.want {
				t.Errorf("got\n%s\nwant\n%s", got, test.want)
			}
		})
	}
}
