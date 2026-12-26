package hops

import (
	"encoding/json/v2"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

const supported = "(supported: dummy, http, openvpn, ppp, script, socks, ssh, tor, wireguard)"

// hopTest describes the result of reading a hop from a profile. The result is either a hop or an error message.
type hopTest struct {
	document string
	want     Hop
	wantErr  string
	warnings []string
}

func runHopTests(t *testing.T, tests map[string]hopTest) {
	t.Helper()
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got, warnings, err := jsonconf.Decode([]byte(test.document), Read)
			if !reflect.DeepEqual(warnings, test.warnings) {
				t.Errorf("got the warnings %q, want %q", warnings, test.warnings)
			}
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Errorf("got the error %q, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %s, want %s", dump(t, got), dump(t, test.want))
			}
			// Hops from a profile are already complete.
			again, err := Complete(got, "")
			if err != nil || !reflect.DeepEqual(again, got) {
				t.Errorf("completing the hop again returned (%s, %v)", dump(t, again), err)
			}
		})
	}
}

// dump returns a readable representation of a hop.
func dump(t *testing.T, hop Hop) string {
	t.Helper()
	text, err := json.Marshal(hop, json.WithMarshalers(json.MarshalFunc(func(d time.Duration) ([]byte, error) {
		return json.Marshal(d.String())
	})))
	if err != nil {
		t.Fatal(err)
	}
	return reflect.TypeOf(hop).String() + string(text)
}

func dummy(options Options) *Dummy { return &Dummy{options} }

func udp(address string) DNSServer {
	return DNSServer{Address: netip.AddrPortFrom(netip.MustParseAddr(address), 53)}
}

func tcp(endpoint string) DNSServer {
	return DNSServer{Address: netip.MustParseAddrPort(endpoint), TCP: true}
}

func TestParseHop(t *testing.T) {
	socks := func(endpoint string) *SOCKS {
		return &SOCKS{Address: netip.MustParseAddrPort(endpoint), Version: 5}
	}
	http := func(endpoint string) *HTTP {
		return &HTTP{Address: netip.MustParseAddrPort(endpoint)}
	}
	for group, tests := range map[string]map[string]hopTest{
		"type": {
			"lower case": {document: `{"type": "socks", "address": "192.0.2.1"}`, want: socks("192.0.2.1:1080")},
			"mixed case": {document: `{"type": "Socks", "address": "192.0.2.1"}`, want: socks("192.0.2.1:1080")},
			"upper case": {document: `{"type": "SOCKS", "address": "192.0.2.1"}`, want: socks("192.0.2.1:1080")},
			"last":       {document: `{"address": "192.0.2.1", "type": "http"}`, want: http("192.0.2.1:3128")},
		},
		"unknown_type": {
			"unknown":   {document: `{"type": "vpn"}`, wantErr: `type: unknown hop type "vpn" ` + supported},
			"empty":     {document: `{"type": ""}`, wantErr: `type: unknown hop type "" ` + supported},
			"spaces":    {document: `{"type": " tor"}`, wantErr: `type: unknown hop type " tor" ` + supported},
			"missing":   {document: `{"address": "192.0.2.1"}`, wantErr: `the property "type" is required ` + supported},
			"null":      {document: `{"type": null}`, wantErr: "type: must be a string, not null"},
			"no object": {document: `"tor"`, wantErr: "must be an object, not a string"},
		},
		"internal_type": {
			"tun2socks": {document: `{"type": "tun2socks"}`, wantErr: `type: unknown hop type "tun2socks" ` + supported},
			"socksapp":  {document: `{"type": "socksapp"}`, wantErr: `type: unknown hop type "socksapp" ` + supported},
			"hop":       {document: `{"type": "hop"}`, wantErr: `type: unknown hop type "hop" ` + supported},
		},
		"openconnect": {
			"type": {
				document: `{"type": "OpenConnect", "protocol": "nc"}`,
				wantErr: `type: "OpenConnect" is not a hop type; use the type "script" with extra/scripts/openconnect ` +
					"from the source code of pallium",
			},
		},
		"quiet": {
			"missing": {document: `{"type": "dummy"}`, want: dummy(Options{})},
			"null":    {document: `{"type": "dummy", "quiet": null}`, want: dummy(Options{})},
			"true":    {document: `{"type": "dummy", "quiet": true}`, want: dummy(Options{Quiet: new(true)})},
			"false":   {document: `{"type": "dummy", "quiet": false}`, want: dummy(Options{Quiet: new(false)})},
			"text":    {document: `{"type": "dummy", "quiet": "no"}`, wantErr: "quiet: must be true or false, not a string"},
		},
		"providing_routes": {
			"ignored": {
				document: `{"type": "dummy", "providing_routes": ["0.0.0.0/0"]}`,
				want:     dummy(Options{}),
				warnings: []string{"providing_routes: unknown property (supported: dns, quiet, type)"},
			},
		},
		"dns": {
			"missing": {document: `{"type": "dummy"}`, want: dummy(Options{})},
			"none":    {document: `{"type": "dummy", "dns": []}`, want: dummy(Options{DNS: []DNSServer{}})},
			"addresses": {
				document: `{"type": "dummy", "dns": ["192.0.2.53", "2001:db8::53"]}`,
				want:     dummy(Options{DNS: []DNSServer{udp("192.0.2.53"), udp("2001:db8::53")}}),
			},
			"tcp": {
				document: `{"type": "dummy", "dns": ["tcp://192.0.2.53", "tcp://192.0.2.53:5353", "tcp://2001:db8::53",
					"tcp://[2001:db8::53]", "tcp://[2001:db8::53]:5353"]}`,
				want: dummy(Options{DNS: []DNSServer{tcp("192.0.2.53:53"), tcp("192.0.2.53:5353"), tcp("[2001:db8::53]:53"),
					tcp("[2001:db8::53]:53"), tcp("[2001:db8::53]:5353")}}),
			},
			"both": {
				document: `{"type": "dummy", "dns": ["tcp://192.0.2.53", "192.0.2.54"]}`,
				want:     dummy(Options{DNS: []DNSServer{tcp("192.0.2.53:53"), udp("192.0.2.54")}}),
			},
			"default port": {
				document: `{"type": "dummy", "dns": ["192.0.2.53:53"]}`,
				want:     dummy(Options{DNS: []DNSServer{udp("192.0.2.53")}}),
			},
			"port without tcp": {
				document: `{"type": "dummy", "dns": ["192.0.2.54", "192.0.2.53:5353"]}`,
				wantErr:  "dns[1]: a DNS server without tcp:// cannot have a port",
			},
			"host names": {
				document: `{"type": "dummy", "dns": ["dns.example", "tcp://dns.example:53"]}`,
				wantErr: `dns[0]: a DNS server must have the format <ip> or tcp://<ip>[:<port>]: "dns.example" is not an IP address` +
					"\n" +
					`dns[1]: a DNS server must have the format <ip> or tcp://<ip>[:<port>]: "dns.example" is not an IP address`,
			},
			"other protocol": {
				document: `{"type": "dummy", "dns": ["udp://192.0.2.53"]}`,
				wantErr:  `dns[0]: a DNS server must have the format <ip> or tcp://<ip>[:<port>]: "udp" is not an IP address`,
			},
			"text": {document: `{"type": "dummy", "dns": "192.0.2.53"}`, wantErr: "dns: must be an array, not a string"},
			"null": {document: `{"type": "dummy", "dns": null}`, wantErr: "dns: must be an array, not null"},
			"number": {
				document: `{"type": "dummy", "dns": [1]}`, wantErr: "dns[0]: must be a string, not a number",
			},
		},
		"empty_text": { // An empty text must not select the default.
			"Tor": {document: `{"type": "tor", "user": "", "tor_path": ""}`, wantErr: "user: must not be empty\ntor_path: must not be empty"},
			"SSH": {document: `{"type": "ssh", "destination": "", "user": ""}`, wantErr: "destination: must not be empty\nuser: must not be empty"},
			"OpenVPN": {
				document: `{"type": "openvpn", "config": "", "username": "", "openvpn_path": ""}`,
				wantErr:  "config: must not be empty\nusername: must not be empty\nopenvpn_path: must not be empty",
			},
			"SOCKS":  {document: `{"type": "socks", "tun2socks_path": ""}`, wantErr: "tun2socks_path: must not be empty"},
			"HTTP":   {document: `{"type": "http", "tun2socks_path": ""}`, wantErr: "tun2socks_path: must not be empty"},
			"script": {document: `{"type": "script", "interface": ""}`, wantErr: "interface: must not be empty"},
			"PPP":    {document: `{"type": "ppp", "provider": "", "device": ""}`, wantErr: "provider: must not be empty\ndevice: must not be empty"},
		},
		"address": {
			"SOCKS default port": {document: `{"type": "socks", "address": "192.0.2.1"}`, want: socks("192.0.2.1:1080")},
			"SOCKS port":         {document: `{"type": "socks", "address": "192.0.2.1:9050"}`, want: socks("192.0.2.1:9050")},
			"HTTP default port":  {document: `{"type": "http", "address": "192.0.2.1"}`, want: http("192.0.2.1:3128")},
			"HTTP port":          {document: `{"type": "http", "address": "192.0.2.1:8080"}`, want: http("192.0.2.1:8080")},
			"IPv6":               {document: `{"type": "http", "address": "2001:db8::1"}`, want: http("[2001:db8::1]:3128")},
			"IPv6 port":          {document: `{"type": "socks", "address": "[2001:db8::1]:9050"}`, want: socks("[2001:db8::1]:9050")},
			"IPv4 as IPv6":       {document: `{"type": "socks", "address": "::ffff:192.0.2.1"}`, want: socks("192.0.2.1:1080")},
			"host name": {
				document: `{"type": "socks", "address": "proxy.example:1080"}`,
				wantErr:  `address: the server must have the format <ip>[:<port>]: "proxy.example" is not an IP address`,
			},
			"invalid port": {
				document: `{"type": "http", "address": "192.0.2.1:99999"}`,
				wantErr: `address: the server must have the format <ip>[:<port>]: "99999" is not a port number between 1 and ` +
					"65535",
			},
			"missing": {document: `{"type": "socks"}`, wantErr: `the property "address" is required`},
			"null":    {document: `{"type": "http", "address": null}`, wantErr: "address: must be a string, not null"},
		},
		"socks": {
			"all properties": {
				document: `{"type": "socks", "address": "192.0.2.1:1", "username": "jane.doe", "password": "pass:/@",
					"tun2socks_path": "/opt/tun2socks", "version": 5, "dns": ["tcp://192.0.2.53"], "quiet": true}`,
				want: &SOCKS{
					DNS: []DNSServer{tcp("192.0.2.53:53")}, Quiet: new(true),
					Address:  netip.MustParseAddrPort("192.0.2.1:1"),
					Username: "jane.doe", Password: "pass:/@", Tun2socks: "/opt/tun2socks",
					Version: 5,
				},
			},
			"version 4": {
				document: `{"type": "socks", "address": "192.0.2.1", "username": "jane", "version": 4}`,
				want:     &SOCKS{Address: netip.MustParseAddrPort("192.0.2.1:1080"), Username: "jane", Version: 4},
			},
			"password with version 4": {
				document: `{"type": "socks", "address": "192.0.2.1", "username": "jane", "password": "secret", "version": 4}`,
				wantErr:  "password: requires version 5 of the protocol",
			},
			"longest credentials": {
				document: `{"type": "socks", "address": "192.0.2.1", "username": "` + strings.Repeat("a", 255) + `", "password": "` +
					strings.Repeat("ä", 127) + `"}`,
				want: &SOCKS{
					Address: netip.MustParseAddrPort("192.0.2.1:1080"), Username: strings.Repeat("a", 255),
					Password: strings.Repeat("ä", 127), Version: 5,
				},
			},
			"too long credentials": {
				document: `{"type": "socks", "address": "192.0.2.1", "username": "` + strings.Repeat("a", 256) + `", "password": "` +
					strings.Repeat("ä", 128) + `"}`,
				wantErr: "username: must not be longer than 255 bytes\npassword: must not be longer than 255 bytes",
			},
			"no credentials": {
				document: `{"type": "socks", "address": "192.0.2.1", "username": null, "password": null}`,
				want:     socks("192.0.2.1:1080"),
			},
			"user name without password": {
				document: `{"type": "socks", "address": "192.0.2.1", "username": "jane"}`,
				want: &SOCKS{
					Address: netip.MustParseAddrPort("192.0.2.1:1080"), Username: "jane", Version: 5,
				},
			},
			"password without user name": {
				document: `{"type": "socks", "address": "192.0.2.1", "password": "secret"}`,
				wantErr:  "password: requires a username",
			},
			"wrong version": {
				document: `{"type": "socks", "address": "192.0.2.1", "version": 6}`, wantErr: "version: must be 4 or 5",
			},
			"version 0": {
				document: `{"type": "socks", "address": "192.0.2.1", "version": 0}`, wantErr: "version: must be 4 or 5",
			},
			"several mistakes": {
				document: `{"type": "socks", "username": 1, "password": ["secret"], "version": "5"}`,
				wantErr: "username: must be a string, not a number\npassword: must be a string, not an array\n" +
					"version: must be an integer, not a string",
			},
		},
		"http": {
			"all properties": {
				document: `{"type": "http", "address": "192.0.2.1:8080", "username": "jane", "password": "secret",
					"tun2socks_path": "tun2socks-custom"}`,
				want: &HTTP{
					Address:  netip.MustParseAddrPort("192.0.2.1:8080"),
					Username: "jane", Password: "secret", Tun2socks: "tun2socks-custom"},
			},
			"colon in username": {
				document: `{"type": "http", "address": "192.0.2.1", "username": "ja:ne", "password": "a:b"}`,
				wantErr:  "username: must not contain a colon, which separates the username from the password",
			},
			"long credentials": { // They are only limited by the server.
				document: `{"type": "http", "address": "192.0.2.1", "username": "` + strings.Repeat("a", 256) + `", "password": "a:b"}`,
				want: &HTTP{
					Address: netip.MustParseAddrPort("192.0.2.1:3128"), Username: strings.Repeat("a", 256), Password: "a:b",
				},
			},
			"version": {
				document: `{"type": "http", "address": "192.0.2.1:8080", "version": 5}`,
				want:     http("192.0.2.1:8080"),
				warnings: []string{
					"version: unknown property (supported: address, dns, password, quiet, tun2socks_path, type, username)",
				},
			},
		},
		"openvpn": {
			"defaults": {
				document: `{"type": "openvpn", "config": "client.ovpn"}`,
				want:     &OpenVPN{Config: "client.ovpn", Timeout: time.Minute},
			},
			"all properties": {
				document: `{"type": "openvpn", "config": "/etc/client.ovpn", "username": "jane", "password": "secret",
					"timeout": 2.5, "openvpn_path": "/opt/openvpn"}`,
				want: &OpenVPN{
					Config: "/etc/client.ovpn", Username: new("jane"), Password: new("secret"), Timeout: 2500 * time.Millisecond,
					Program: "/opt/openvpn",
				},
			},
			"no password": {
				document: `{"type": "openvpn", "config": "a", "username": "jane", "password": null}`,
				want:     &OpenVPN{Config: "a", Username: new("jane"), Timeout: time.Minute},
			},
			"empty password": {
				document: `{"type": "openvpn", "config": "a", "username": "jane", "password": ""}`,
				want:     &OpenVPN{Config: "a", Username: new("jane"), Password: new(""), Timeout: time.Minute},
			},
			"no configuration": {document: `{"type": "openvpn"}`, wantErr: `the property "config" is required`},
			"wrong timeout": {
				document: `{"type": "openvpn", "config": "a", "timeout": 0}`, wantErr: "timeout: must be greater than 0",
			},
		},
		"tor": {
			"defaults": {
				document: `{"type": "tor"}`, want: &Tor{Timeout: 5 * time.Minute, CircuitBuildTimeout: time.Minute},
			},
			"all properties": {
				document: `{"type": "tor", "timeout": 10, "circuit_build_timeout": 5, "builtin_dns": false,
					"user": "debian-tor", "onion_support": false, "tor_args": ["--ExitNodes", "{de}"], "tor_path": "/opt/tor"}`,
				want: &Tor{
					Timeout: 10 * time.Second, CircuitBuildTimeout: 5 * time.Second, DisableBuiltinDNS: true,
					DisableOnionSupport: true, User: "debian-tor", Args: []string{"--ExitNodes", "{de}"}, Program: "/opt/tor",
				},
			},
			"explicit defaults": {
				document: `{"type": "tor", "timeout": 300, "circuit_build_timeout": 60, "builtin_dns": true, "user": null,
					"onion_support": true, "tor_args": null}`,
				want: &Tor{Timeout: 5 * time.Minute, CircuitBuildTimeout: time.Minute},
			},
			"wrong arguments": {
				document: `{"type": "tor", "tor_args": "--ExitNodes {de}"}`, wantErr: "tor_args: must be an array, not a string",
			},
		},
		"ssh": {
			"defaults": {
				document: `{"type": "ssh", "destination": "jane@example.com"}`,
				want:     &SSH{Destination: "jane@example.com", Timeout: 30 * time.Second},
			},
			"all properties": {
				document: `{"type": "ssh", "destination": "example.com", "user": "you", "ssh_args": ["-p", "2222"],
					"timeout": 5}`,
				want: &SSH{Destination: "example.com", User: "you", Args: []string{"-p", "2222"}, Timeout: 5 * time.Second},
			},
			"no destination": {document: `{"type": "ssh"}`, wantErr: `the property "destination" is required`},
			"wrong arguments": {
				document: `{"type": "ssh", "destination": "example.com", "ssh_args": ["-p", 2222]}`,
				wantErr:  "ssh_args[1]: must be a string, not a number",
			},
		},
		"wireguard": {
			"configuration": {
				document: `{"type": "wireguard", "config": "/etc/wireguard/wg0.conf"}`,
				want:     &WireGuard{Config: "/etc/wireguard/wg0.conf"},
			},
			"no configuration":    {document: `{"type": "wireguard"}`, wantErr: `the property "config" is required`},
			"empty configuration": {document: `{"type": "wireguard", "config": ""}`, wantErr: "config: must not be empty"},
		},
		"script": {
			"defaults": {
				document: `{"type": "script", "path": "./connect"}`,
				want:     &Script{Command: []string{"./connect"}, Interface: "tun0", Variables: map[string]string{}},
			},
			"all properties": {
				document: `{"type": "script", "path": ["/opt/connect", "--fast"], "interface": "ppp0", "dns": ["192.0.2.53"],
					"quiet": true, "destination": "server.example.com", "Port": 443, "verify": false, "ratio": 1.50}`,
				want: &Script{
					DNS: []DNSServer{udp("192.0.2.53")}, Quiet: new(true),
					Command:   []string{"/opt/connect", "--fast"},
					Interface: "ppp0",
					Variables: map[string]string{
						"destination": "server.example.com", "Port": "443", "verify": "false", "ratio": "1.50",
					},
				},
			},
			"no path":       {document: `{"type": "script"}`, wantErr: `the property "path" is required`},
			"empty path":    {document: `{"type": "script", "path": ""}`, wantErr: "path: must contain a program"},
			"empty command": {document: `{"type": "script", "path": []}`, wantErr: "path: must contain a program"},
			"wrong path": {
				document: `{"type": "script", "path": {}}`, wantErr: "path: must be a string or an array of strings, not an object",
			},
			"wrong interface": {
				document: `{"type": "script", "path": "a", "interface": "a/b"}`,
				wantErr:  `interface: "a/b" is not a valid interface name`,
			},
			"wrong variables": {
				document: `{"type": "script", "path": "a", "list": [], "nothing": null, "a=b": "c"}`,
				wantErr: "list: must be a string, a number or a boolean, not an array\n" +
					"nothing: must be a string, a number or a boolean, not null",
			},
			"impossible variable": {
				document: `{"type": "script", "path": "a", "a=b": "c"}`,
				wantErr:  `["a=b"]: cannot be passed to the program in an environment variable`,
			},
			"ambiguous variables": {
				document: `{"type": "script", "path": "a", "User": "x", "user": "y", "Interface": "z"}`,
				wantErr: "Interface: differs from the property \"interface\" only in case\n" +
					"user: differs from the property \"User\" only in case",
			},
		},
		"ppp": {
			"defaults": {document: `{"type": "ppp"}`, want: &PPP{Provider: "provider", Timeout: time.Minute}},
			"all properties": {
				document: `{"type": "ppp", "provider": "isp", "device": "eth0", "timeout": 1.5}`,
				want:     &PPP{Provider: "isp", Device: "eth0", Timeout: 1500 * time.Millisecond},
			},
			"no device":        {document: `{"type": "ppp", "device": null}`, want: &PPP{Provider: "provider", Timeout: time.Minute}},
			"negative timeout": {document: `{"type": "ppp", "timeout": -1}`, wantErr: "timeout: must be greater than 0"},
			"provider as path": {
				document: `{"type": "ppp", "provider": "../isp"}`,
				wantErr:  "provider: must be the name of a file in /etc/ppp/peers, not a path",
			},
			"wrong device": {
				document: `{"type": "ppp", "device": "eth0 "}`, wantErr: `device: "eth0 " is not a valid interface name`,
			},
		},
	} {
		t.Run(group, func(t *testing.T) { runHopTests(t, tests) })
	}
}

// TestTypes makes sure that the names in the registry match the ones that the hops report.
func TestTypes(t *testing.T) {
	for name, newHop := range types {
		if got := newHop().Type(); got != name {
			t.Errorf("the hop with the name %q has the type %q", name, got)
		}
	}
	if got, want := "(supported: "+strings.Join(Types(), ", ")+")", supported; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// TestComplete covers hops that are created in code. All other cases are part of [TestParseHop].
func TestComplete(t *testing.T) {
	address := netip.MustParseAddr("192.0.2.1")
	for name, test := range map[string]struct {
		hop     Hop
		want    Hop
		wantErr string
	}{
		"default ports": {
			hop: &SOCKS{
				DNS:     []DNSServer{{Address: netip.AddrPortFrom(address, 0), TCP: true}},
				Address: netip.AddrPortFrom(address, 0),
			},
			want: &SOCKS{
				DNS:     []DNSServer{tcp("192.0.2.1:53")},
				Address: netip.AddrPortFrom(address, 1080),
				Version: 5,
			},
		},
		"no hop":              {hop: nil, wantErr: "chain[1]: must not be empty"},
		"no address":          {hop: &HTTP{}, wantErr: `chain[1]: the property "address" is required`},
		"no DNS server":       {hop: &Dummy{Options{DNS: make([]DNSServer, 1)}}, wantErr: "chain[1].dns[0]: the DNS server has no address"},
		"wrong SOCKS version": {hop: &SOCKS{Address: netip.AddrPortFrom(address, 1), Version: 3}, wantErr: "chain[1].version: must be 4 or 5"},
		"username for SOCKS 4": {
			hop: &SOCKS{Address: netip.AddrPortFrom(address, 1), Version: 4, Username: "a\x00"}, wantErr: "chain[1].username: must not contain null characters",
		},
		"negative timeout":      {hop: &Tor{Timeout: -1}, wantErr: "chain[1].timeout: must be greater than 0"},
		"negative Tor timeout":  {hop: &Tor{CircuitBuildTimeout: -1}, wantErr: "chain[1].circuit_build_timeout: must be greater than 0"},
		"script with interface": {hop: &Script{Command: []string{"a"}, Variables: map[string]string{"interface": "b"}}, wantErr: `chain[1].interface: differs from the property "interface" only in case`},
		"null character":        {hop: &Script{Command: []string{"a"}, Variables: map[string]string{"b": "\x00"}}, wantErr: "chain[1].b: cannot be passed to the program in an environment variable"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Complete(test.hop, "chain[1]")
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Errorf("got the error %q, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Errorf("got (%s, %v), want %s", dump(t, got), err, dump(t, test.want))
			}
		})
	}
}

// TestCompleteCopies makes sure that a hop of the caller does not change.
func TestCompleteCopies(t *testing.T) {
	original := func() Hop {
		return &SOCKS{
			DNS:     []DNSServer{{Address: netip.MustParseAddrPort("192.0.2.53:0")}},
			Address: netip.MustParseAddrPort("192.0.2.1:0"),
		}
	}
	hop := original()
	if _, err := Complete(hop, ""); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(hop, original()) {
		t.Errorf("the hop has changed to %s", dump(t, hop))
	}
}

func TestDNSServerString(t *testing.T) {
	for _, text := range []string{"192.0.2.53", "2001:db8::53", "tcp://192.0.2.53", "tcp://192.0.2.53:5353",
		"tcp://2001:db8::53", "tcp://[2001:db8::53]:5353"} {
		hop, _, err := jsonconf.Decode([]byte(`{"type": "dummy", "dns": ["`+text+`"]}`), Read)
		if err != nil {
			t.Error(err)
			continue
		}
		if got := hop.CommonOptions().DNS[0].String(); got != text {
			t.Errorf("got %q, want %q", got, text)
		}
	}
}
