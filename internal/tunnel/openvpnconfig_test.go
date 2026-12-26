package tunnel

import (
	"fmt"
	"strings"
	"testing"
)

func TestAdaptOpenVPN(t *testing.T) {
	const unchanged = ""
	for name, test := range map[string]struct {
		setup   openVPNSetup
		content string
		want    string // unchanged if nothing has to be disabled
	}{
		"usual file":       {openVPNSetup{}, "client\ndev tun\nproto udp\nremote vpn.example.org 1194\nauth-user-pass\nverb 3\n", unchanged},
		"empty file":       {openVPNSetup{}, "", unchanged},
		"daemon":           {openVPNSetup{root: true}, "client\n daemon\ndev tun", "client\n#  daemon\ndev tun"},
		"daemon with name": {openVPNSetup{root: true}, "\"--daemon\" ovpn ; name\r\n", "# \"--daemon\" ovpn ; name\r\n"},
		"other users":      {openVPNSetup{root: true}, "user nobody\ngroup nogroup\n", unchanged},
		"management": {
			openVPNSetup{root: true}, "management localhost 7505 secret\nverb 3\nmanagement-client-user root\nmanagement-external-key\n",
			"# management localhost 7505 secret\nverb 3\n# management-client-user root\nmanagement-external-key\n"},
		"other users without root privileges": {
			openVPNSetup{}, "user nobody\npersist-tun\n--group nogroup\n", "# user nobody\npersist-tun\n# --group nogroup\n"},
		"credentials": {
			openVPNSetup{hasCredentials: true}, "auth-user-pass file\n<auth-user-pass>\njane\nsecret\n</auth-user-pass>\nverb 3\n",
			"# auth-user-pass file\n# <auth-user-pass>\n# jane\n# secret\n# </auth-user-pass>\nverb 3\n"},
		"credentials only in the file": {openVPNSetup{}, "<auth-user-pass>\njane\nsecret\n</auth-user-pass>\n", unchanged},
		"scripts for DNS servers": {
			openVPNSetup{}, "script-security 2\nup /etc/openvpn/update-resolv-conf\ndown \"/usr/bin/update-systemd-resolved arg\"\nup /etc/openvpn/up.sh\n",
			"script-security 2\n# up /etc/openvpn/update-resolv-conf\n# down \"/usr/bin/update-systemd-resolved arg\"\nup /etc/openvpn/up.sh\n"},
		"content of another file": {openVPNSetup{}, "<ca>\ndaemon\nuser nobody\n  </ca>\n<connection>\nremote a\ndaemon\n</connection>\n",
			"<ca>\ndaemon\nuser nobody\n  </ca>\n<connection>\nremote a\n# daemon\n</connection>\n"},
		"unfinished content":                     {openVPNSetup{}, "daemon\n<ca>\ndaemon\n", "# daemon\n<ca>\ndaemon\n"},
		"option that does not begin with a name": {openVPNSetup{}, "# daemon\n; daemon\nsetenv daemon 1\nup\n--\n\n", unchanged},
		"byte order mark":                        {openVPNSetup{}, "\uFEFFdaemon\n", "# \uFEFFdaemon\n"},
	} {
		got, changed := test.setup.adapt(test.content)
		want := test.want
		if want == unchanged {
			want = test.content
		}
		if got != want || changed != (test.want != unchanged) {
			t.Errorf("%s: got %q (changed: %v), want %q", name, got, changed, want)
		}
		if strings.Count(got, "\n") != strings.Count(test.content, "\n") {
			t.Errorf("%s: the number of lines has changed", name)
		}
	}
}

func TestPermitsUpScript(t *testing.T) {
	for content, want := range map[string]bool{
		"client\ndev tun\ndown /etc/openvpn/down.sh\nroute-up /etc/openvpn/up.sh\n": true,
		"":                            true,
		"script-security 2\n":         true,
		"script-security\n":           true, // openvpn reports this error.
		"script-security 3 system\n":  true,
		"# up a\n<ca>\nup a\n</ca>\n": true,
		"up /etc/openvpn/up.sh\n":     false,
		"--chroot /var/empty\n":       false,
		"config other.conf\n":         false,
		"script-security 1\n":         false,
		"script-security 0\n":         false,
	} {
		if got := permitsUpScript(content); got != want {
			t.Errorf("got %v for %q", got, content)
		}
	}
}

func TestRequiresUDP(t *testing.T) {
	for content, want := range map[string]bool{
		"remote a 1194\n":                                                   true,
		"remote a 1194 udp\nproto udp\n":                                    true,
		"remote a 1194\nproto tcp\n":                                        false,
		"remote a 1194\n--proto tcp4-client":                                false,
		"remote a 1194 udp\nremote a 443 tcp-client\n":                      false,
		"<connection>\nremote a 443 tcp\n</connection>\n":                   false,
		"remote tcp.example.org tcp\n# proto tcp\n<ca>\nproto tcp\n</ca>\n": true,
		"config other.conf\n":                                               false,
	} {
		if got := requiresUDP(content); got != want {
			t.Errorf("got %v for %q", got, content)
		}
	}
}

func TestSplitOpenVPNLine(t *testing.T) {
	for line, want := range map[string]string{
		"":                             "[]",
		"  \t\n":                       "[]",
		"client\r\n":                   `["client"]`,
		"remote  host\t1194 # comment": `["remote" "host" "1194"]`,
		"a#b;c ;d":                     `["a#b;c"]`,
		`a "b c" 'd "e' "f'g"`:         `["a" "b c" "d \"e" "f'g"]`,
		`a "" ''`:                      `["a" "" ""]`,
		`a b\ c d\\e "f\"g" 'h\i'`:     `["a" "b c" "d\\e" "f\"g" "h\\i"]`,
		`a "b"c`:                       `["a" "b" "c"]`,
		`a b"c d"`:                     `["a" "b\"c" "d\""]`,
		"a \\\n":                       `["a"]`,
		"a b\\\n":                      `["a" "b\n"]`,
		// openvpn does not accept these lines.
		`a "b`:  "[]",
		`a 'b`:  "[]",
		`a \b`:  "[]",
		"a b\\": "[]",
	} {
		if got := fmt.Sprintf("%q", splitOpenVPNLine(line)); got != want {
			t.Errorf("got %s for %q, want %s", got, line, want)
		}
	}
}
