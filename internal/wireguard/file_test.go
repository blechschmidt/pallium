package wireguard

import (
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// key returns a key that consists of the same byte, and its notation in a file.
func key(b byte) (Key, string) {
	var k Key
	for i := range k {
		k[i] = b
	}
	return k, base64.StdEncoding.EncodeToString(k[:])
}

func prefixes(texts ...string) []netip.Prefix {
	var result []netip.Prefix
	for _, text := range texts {
		result = append(result, netip.MustParsePrefix(text))
	}
	return result
}

func addresses(texts ...string) []netip.Addr {
	var result []netip.Addr
	for _, text := range texts {
		result = append(result, netip.MustParseAddr(text))
	}
	return result
}

func TestParseFile(t *testing.T) {
	private, privateText := key(1)
	public, publicText := key(2)
	preshared, presharedText := key(3)
	public2, public2Text := key(4)
	const minimalAddress = "10.0.0.2/32"
	minimal := "[Interface]\nPrivateKey = " + privateText + "\nAddress = " + minimalAddress + "\n"
	peer := "[Peer]\nPublicKey = " + publicText + "\nEndpoint = 192.0.2.1:51820\n"
	device := Device{PrivateKey: private, Peers: []Peer{{PublicKey: public, Host: "192.0.2.1", Port: 51820}}}
	for name, test := range map[string]struct {
		content string
		want    File
	}{
		"interface": {
			content: "[Interface]\nPrivateKey = " + privateText + "\nListenPort = 51821\nFwMark = 0xca6c\nAddress = 10.0.0.2/24, fd00::2/64\n" +
				"DNS = 10.0.0.1, fd00::1\nMTU = 1380\n" + peer,
			want: File{
				Device:    Device{PrivateKey: private, ListenPort: 51821, Mark: 0xca6c, Peers: device.Peers},
				Addresses: prefixes("10.0.0.2/24", "fd00::2/64"), DNS: addresses("10.0.0.1", "fd00::1"), MTU: 1380,
			},
		},
		"peer": {
			content: minimal + "[Peer]\nPublicKey = " + publicText + "\nPresharedKey = " + presharedText +
				"\nEndpoint = [2001:db8::1]:1234\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
			want: File{Addresses: prefixes(minimalAddress), Device: Device{PrivateKey: private, Peers: []Peer{{
				PublicKey: public, PresharedKey: preshared, Host: "2001:db8::1", Port: 1234, Keepalive: 25, AllowedIPs: prefixes("0.0.0.0/0", "::/0"),
			}}}},
		},
		// The former version of pallium did not accept a file without PresharedKey, DNS or PersistentKeepalive.
		"optional_keys": {content: minimal + peer, want: File{Device: device, Addresses: prefixes(minimalAddress)}},
		"several_peers": {
			content: minimal + peer + "[Peer]\nPublicKey = " + public2Text + "\nAllowedIPs = 10.1.0.0/16\n",
			want: File{Addresses: prefixes(minimalAddress), Device: Device{PrivateKey: private, Peers: []Peer{
				device.Peers[0], {PublicKey: public2, AllowedIPs: prefixes("10.1.0.0/16")},
			}}},
		},
		"notation": { // like that of wg and wg-quick
			content: "\uFEFF# a comment\r\n\r\n [interface] # another one\r\nprivatekey=" + privateText + "# and another one\r\n\tADDRESS\t=\t10.0.0.2 fd00::2\r\n" +
				"Address=10.0.0.3/8\r\n[PEER]\r\nEndpoint=vpn.example.org:1\r\nPublicKey=" + publicText + "\r\nAllowedIPs=\r\nPersistentKeepalive=off\r\nPresharedKey=" + presharedText,
			want: File{
				Device:    Device{PrivateKey: private, Peers: []Peer{{PublicKey: public, PresharedKey: preshared, Host: "vpn.example.org", Port: 1}}},
				Addresses: prefixes("10.0.0.2/32", "fd00::2/128", "10.0.0.3/8"),
			},
		},
		"repeated_settings": {
			content: minimal + "DNS = 10.0.0.1\nDNS = 10.0.0.3\nMTU = 1300\nMTU = 1400\nFwMark = 1\nFwMark = off\n" + peer +
				"AllowedIPs = 10.0.0.5/24\nAllowedIPs = 10.1.0.1, 2001:db8::1/32\n",
			want: File{
				Device: Device{PrivateKey: private, Peers: []Peer{{
					PublicKey: public, Host: "192.0.2.1", Port: 51820, AllowedIPs: prefixes("10.0.0.0/24", "10.1.0.1/32", "2001:db8::/32"),
				}}},
				Addresses: prefixes(minimalAddress), DNS: addresses("10.0.0.1", "10.0.0.3"), MTU: 1400,
			},
		},
		"ignored": {
			content: minimal + "Table = off\nPreUp = echo = a\nPostUp = b\nPostUp = c\nPreDown = d\nPostDown = e\nSaveConfig = true\nDNS = 10.0.0.1, corp.example, example.org\n" + peer,
			want: File{
				Device: device, Addresses: prefixes(minimalAddress), DNS: addresses("10.0.0.1"),
				Ignored: []string{
					"Table", "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig", "the search domain corp.example", "the search domain example.org",
				},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseFile(test.content)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*got, test.want) {
				t.Errorf("got %+v, want %+v", *got, test.want)
			}
		})
	}
}

func TestParseFileErrors(t *testing.T) {
	_, privateText := key(1)
	_, publicText := key(2)
	minimal := "[Interface]\nPrivateKey = " + privateText + "\nAddress = 10.0.0.2\n"
	peer := "[Peer]\nPublicKey = " + publicText + "\n"
	const badKey = "the key does not consist of 32 bytes in base64"
	for name, test := range map[string]struct{ content, want string }{
		"empty":                   {"", "the section [Interface] is missing"},
		"no private key":          {"[Interface]\nAddress = 10.0.0.2\n" + peer, "the setting PrivateKey is missing"},
		"no address":              {"[Interface]\nPrivateKey = " + privateText + "\n" + peer, "the setting Address is missing"},
		"no peer":                 {minimal, "the section [Peer] is missing"},
		"no public key":           {minimal + "[Peer]\nEndpoint = a:1\n", "the setting PublicKey of a peer is missing"},
		"no endpoint":             {minimal + peer, "no peer has the setting Endpoint, so there is no server to connect to"},
		"key too short":           {"[Interface]\nPrivateKey = c2VjcmV0\n", "line 2: PrivateKey: " + badKey},
		"key too long":            {"[Interface]\nPrivateKey = " + strings.TrimSuffix(privateText, "=") + "AAAAA\n", "line 2: PrivateKey: " + badKey},
		"superfluous bits in key": {"[Interface]\nPrivateKey = " + strings.TrimSuffix(privateText, "E=") + "F=\n", "line 2: PrivateKey: " + badKey},
		"key not base64":          {"[Interface]\nPrivateKey = %" + privateText[1:] + "\n", "line 2: PrivateKey: " + badKey},
		"public key":              {minimal + "[Peer]\nPublicKey =\n", "line 5: PublicKey: " + badKey},
		"preshared key":           {minimal + peer + "PresharedKey = a\n", "line 6: PresharedKey: " + badKey},
		"no setting":              {"[Interface]\n" + privateText[:43] + "\n", "line 2: this is neither a section nor a setting"},
		"no equals sign":          {"[Interface]\nPrivateKey " + privateText + "\n", "line 2: this is neither a section nor a setting"},
		"only a key":              {"[Interface]\n" + privateText + "\n", "line 2: this is neither a section nor a setting"},
		"unknown section":         {"[Server]\n", "line 1: this is neither a section nor a setting"},
		"setting without section": {"\nAddress = 10.0.0.1\n", `line 2: the setting "Address" precedes the section [Interface]`},
		"wrong section":           {minimal + "Endpoint = 192.0.2.1\n", `line 4: the setting "Endpoint" does not exist in this section`},
		// These settings of AmneziaWG change the protocol, so the kernel could not connect to the server.
		"variant of WireGuard": {minimal + "Jc = 4\n", `line 4: the setting "Jc" does not exist in this section`},
		"address":              {"[Interface]\nAddress = 10.0.0.300\n", `line 2: Address: "10.0.0.300" is not an IP address with an optional prefix length, such as 10.0.0.2/24`},
		"prefix length":        {"[Interface]\nAddress = 10.0.0.1/33\n", `line 2: Address: "10.0.0.1/33" is not an IP address with an optional prefix length, such as 10.0.0.2/24`},
		"network":              {minimal + peer + "AllowedIPs = 10.0.0.0/8, all\n", `line 6: AllowedIPs: "all" is not an IP network in CIDR notation, such as 10.0.0.0/8`},
		"port":                 {minimal + "ListenPort = 65536\n", `line 4: ListenPort: "65536" is not a number between 0 and 65535`},
		"mark":                 {minimal + "FwMark = a\n", `line 4: FwMark: "a" is not a mark, such as 0xca6c`},
		"MTU":                  {minimal + "MTU = 67\n", `line 4: MTU: "67" is not a number between 68 and 65535`},
		"keepalive":            {minimal + peer + "PersistentKeepalive = -1\n", `line 6: PersistentKeepalive: "-1" is not a number between 0 and 65535`},
		"endpoint":             {minimal + peer + "Endpoint = 192.0.2.1:0\n", `line 6: Endpoint: "0" is not a port number between 1 and 65535`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseFile(test.content)
			if err == nil || err.Error() != test.want {
				t.Errorf("got the error %v and %+v, want %q", err, got, test.want)
			}
		})
	}
}

func TestParseEndpoint(t *testing.T) {
	for text, want := range map[string]struct {
		host string
		port uint16
	}{
		"192.0.2.1:1":         {"192.0.2.1", 1},
		"192.0.2.1":           {"192.0.2.1", 51820},
		"[2001:db8::1]:1234":  {"2001:db8::1", 1234},
		"[2001:db8::1]":       {"2001:db8::1", 51820},
		"2001:db8::1:51820":   {"2001:db8::1", 51820}, // like wg
		"2001:db8::1:1234":    {"2001:db8::1", 1234},
		"2001:db8::1":         {"2001:db8::1", 51820},
		"::1":                 {"::1", 51820},
		"1:2:3:4:5:6:7:8":     {"1:2:3:4:5:6:7:8", 51820},
		"vpn.example.org:443": {"vpn.example.org", 443},
		"vpn.example.org":     {"vpn.example.org", 51820},
	} {
		if host, port, err := parseEndpoint(text); err != nil || host != want.host || port != want.port {
			t.Errorf("%s: got %q, %d (%v), want %q, %d", text, host, port, err, want.host, want.port)
		}
	}
	for _, text := range []string{"", ":51820", "a:", "a:b", "a:65536", "a b:1:2", "a b", "[vpn.example.org]:1", "[2001:db8::1]1", "[2001:db8::1", "192.0.2.1:1:1", "2001:db8::1%eth0", "fe80::1%eth0:1"} {
		if host, port, err := parseEndpoint(text); err == nil {
			t.Errorf("%q: got %q and %d without an error", text, host, port)
		}
	}
}

func TestReadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wg0.conf")
	if _, err := ReadFile(path); err == nil || err.Error() != "cannot read the WireGuard configuration: open "+path+": no such file or directory" {
		t.Errorf("got the error %v without a file", err)
	}
	_, secret := key(1)
	if err := os.WriteFile(path, []byte("[Interface]\nPrivateKey "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := ReadFile(path)
	if want := "invalid WireGuard configuration in " + path + ": line 2: this is neither a section nor a setting"; err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %q", err, want)
	}
}
