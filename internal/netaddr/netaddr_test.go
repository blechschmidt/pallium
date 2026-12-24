package netaddr

import (
	"net/netip"
	"testing"
)

// check compares the result of a function with the expected one, which is either a value or an error message.
func check[T comparable](t *testing.T, input string, got T, err error, want T, wantErr string) {
	t.Helper()
	switch {
	case wantErr != "":
		if err == nil || err.Error() != wantErr {
			t.Errorf("%q: got the error %q, want %q", input, err, wantErr)
		}
	case err != nil:
		t.Errorf("%q: unexpected error: %v", input, err)
	case got != want:
		t.Errorf("%q: got %v, want %v", input, got, want)
	}
}

func TestParseEndpoint(t *testing.T) {
	const wrongBrackets = "the only valid format with brackets is [<IPv6 address>]:<port>"
	for _, test := range []struct{ input, address, wantErr string }{
		{"192.0.2.1", "192.0.2.1:0", ""},
		{"192.0.2.1:1080", "192.0.2.1:1080", ""},
		{" 192.0.2.1:65535\n", "192.0.2.1:65535", ""},
		{"2001:db8::1", "[2001:db8::1]:0", ""},
		{"[2001:db8::1]", "[2001:db8::1]:0", ""},
		{"[2001:db8::1]:1080", "[2001:db8::1]:1080", ""},
		{"::", "[::]:0", ""},
		{"", "", `"" is not an IP address`},
		{":1080", "", `"" is not an IP address`},
		{"localhost:1080", "", `"localhost" is not an IP address`},
		{"http://192.0.2.1:1080", "", `"http://192.0.2.1:1080" is not an IP address`},
		{"192.0.2.256", "", `"192.0.2.256" is not an IP address`},
		{"192.0.2.01", "", `"192.0.2.01" is not an IP address`},
		{"192.0.2.1:", "", `"" is not a port number between 1 and 65535`},
		{"192.0.2.1:0", "", `"0" is not a port number between 1 and 65535`},
		{"192.0.2.1:65536", "", `"65536" is not a port number between 1 and 65535`},
		{"192.0.2.1:-1", "", `"-1" is not a port number between 1 and 65535`},
		{"192.0.2.1:http", "", `"http" is not a port number between 1 and 65535`},
		{"192.0.2.1:1:2", "", `"192.0.2.1:1:2" is not an IP address`},
		{"[192.0.2.1]:1080", "", wrongBrackets},
		{"[2001:db8::1]1080", "", wrongBrackets},
		{"[2001:db8::1", "", `"[2001:db8::1" is not an IP address`},
		{"[2001:db8::1]:", "", `"" is not a port number between 1 and 65535`},
		{"fe80::1%eth0", "", "the address fe80::1%eth0 must not have a zone"},
		{"[fe80::1%eth0]:1080", "", "the address fe80::1%eth0 must not have a zone"},
	} {
		var want netip.AddrPort
		if test.address != "" {
			want = netip.MustParseAddrPort(test.address)
		}
		got, err := ParseEndpoint(test.input)
		check(t, test.input, got, err, want, test.wantErr)
	}
}

func TestParseNetwork(t *testing.T) {
	const wrongFormat = " is not an IP network in CIDR notation, such as 10.0.0.0/8"
	for _, test := range []struct{ input, network, wantErr string }{
		{"10.0.0.0/8", "10.0.0.0/8", ""},
		{"0.0.0.0/0", "0.0.0.0/0", ""},
		{"::/0", "::/0", ""},
		{"2001:db8::/32", "2001:db8::/32", ""},
		{"192.0.2.1", "192.0.2.1/32", ""},
		{"2001:db8::1", "2001:db8::1/128", ""},
		{"10.0.0.1/8", "", "10.0.0.1/8 is not the address of a network; the network that contains it is 10.0.0.0/8"},
		{"2001:db8::1/64", "", "2001:db8::1/64 is not the address of a network; the network that contains it is 2001:db8::/64"},
		{"10.0.0.0/33", "", `"10.0.0.0/33"` + wrongFormat},
		{"10.0.0.0/255.0.0.0", "", `"10.0.0.0/255.0.0.0"` + wrongFormat},
		{"10.0.0/8", "", `"10.0.0/8"` + wrongFormat},
		{"/8", "", `"/8"` + wrongFormat},
		{"", "", `"" is not an IP address`},
		{"example.com", "", `"example.com" is not an IP address`},
		{"fe80::1%eth0", "", "the address fe80::1%eth0 must not have a zone"},
	} {
		var want netip.Prefix
		if test.network != "" {
			want = netip.MustParsePrefix(test.network)
		}
		got, err := ParseNetwork(test.input)
		check(t, test.input, got, err, want, test.wantErr)
	}
	if err := CheckNetwork(netip.Prefix{}); err == nil {
		t.Error("the zero value is not a valid network")
	}
}

func TestCheckInterfaceName(t *testing.T) {
	for _, test := range []struct{ name, wantErr string }{
		{"tun0", ""},
		{"eth0.100", ""},
		{"wlp0s20f3", ""},
		{"fifteen-bytes-x", ""},
		{"sixteen-bytes-xx", `the interface name "sixteen-bytes-xx" must have between 1 and 15 bytes`},
		{"", `the interface name "" must have between 1 and 15 bytes`},
		{".", `"." is not a valid interface name`},
		{"..", `".." is not a valid interface name`},
		{"../eth0", `"../eth0" is not a valid interface name`},
		{"eth0:1", `"eth0:1" is not a valid interface name`},
		{"eth 0", `"eth 0" is not a valid interface name`},
		{"eth0\n", `"eth0\n" is not a valid interface name`},
		{"eth\x00", `"eth\x00" is not a valid interface name`},
	} {
		err := CheckInterfaceName(test.name)
		check(t, test.name, struct{}{}, err, struct{}{}, test.wantErr)
	}
}
