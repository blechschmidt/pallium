package dns

import (
	"net/netip"
	"slices"
	"testing"
)

func addresses(texts ...string) []netip.Addr {
	var result []netip.Addr
	for _, text := range texts {
		result = append(result, netip.MustParseAddr(text))
	}
	return result
}

func TestParseResolvConf(t *testing.T) {
	for _, test := range []struct {
		name    string
		content string
		want    []netip.Addr
	}{
		{name: "empty"},
		{
			name: "typical",
			content: "# This file is managed by man:systemd-resolved(8). Do not edit.\n\nnameserver 127.0.0.53\n" +
				"options edns0 trust-ad\nsearch example.com\n",
			want: addresses("127.0.0.53"),
		},
		{
			name:    "several",
			content: "nameserver 192.0.2.1\nnameserver\t2001:db8::1\r\n  nameserver   fe80::1%eth0  \nnameserver 192.0.2.2",
			want:    addresses("192.0.2.1", "2001:db8::1", "fe80::1%eth0", "192.0.2.2"),
		},
		{name: "trailing text", content: "nameserver 192.0.2.1 # comment\n", want: addresses("192.0.2.1")},
		{
			name: "invalid",
			content: "nameserver\nnameserver example.com\n#nameserver 192.0.2.1\n;nameserver 192.0.2.2\n" +
				"nameserver 192.0.2.256\nnameservers 192.0.2.3\nNAMESERVER 192.0.2.4\nnameserver192.0.2.5\n",
		},
	} {
		if got := ParseResolvConf([]byte(test.content)); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}

func TestFormatResolvConf(t *testing.T) {
	servers := addresses("192.0.2.1", "2001:db8::1")
	content := FormatResolvConf(servers)
	if want := "nameserver 192.0.2.1\nnameserver 2001:db8::1\n"; string(content) != want {
		t.Errorf("got %q, want %q", content, want)
	}
	if got := ParseResolvConf(content); !slices.Equal(got, servers) {
		t.Errorf("got %v after reading the result, want %v", got, servers)
	}
	if got := FormatResolvConf(nil); got == nil || len(got) != 0 {
		t.Errorf("got %#v without servers, want an empty file", got) // Without a file, programs would use the one of the host.
	}
}

func TestReplaceServers(t *testing.T) {
	server := netip.MustParseAddr("10.0.0.1")
	for content, want := range map[string]string{
		"":                        "nameserver 10.0.0.1\n",
		"nameserver 127.0.0.53\n": "nameserver 10.0.0.1\n",
		"# comment\n\nnameserver 127.0.0.53\n nameserver ::1\noptions edns0\nsearch example.org": "# comment\n\noptions edns0\n" +
			"search example.org\nnameserver 10.0.0.1\n",
	} {
		if got := string(ReplaceServers([]byte(content), server)); got != want {
			t.Errorf("got %q for %q, want %q", got, content, want)
		}
	}
	if got := ReplaceServers([]byte("nameserver 127.0.0.53\n")); got == nil || len(got) != 0 {
		t.Errorf("got %#v without servers, want an empty file", got)
	}
}

func TestParseOpenVPNOptions(t *testing.T) {
	got := ParseOpenVPNOptions([]string{
		"PATH=/usr/bin",
		"foreign_option_10=dhcp-option DNS 192.0.2.10",
		"foreign_option_2=dhcp-option DNS6 2001:db8::1",
		"foreign_option_1=dhcp-option  DNS 192.0.2.1 ",
		"foreign_option_3=dhcp-option DOMAIN example.com",
		"foreign_option_4=dhcp-option DNS",
		"foreign_option_5=dhcp-option DNS example.com",
		"foreign_option_6",
		"foreign_option_7=",
		"other_option_1=dhcp-option DNS 192.0.2.2",
		"dns=foreign_option_1=dhcp-option DNS 192.0.2.3",
	})
	if want := addresses("192.0.2.1", "2001:db8::1", "192.0.2.10"); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := ParseOpenVPNOptions(nil); got != nil {
		t.Errorf("got %v without options", got)
	}
}
