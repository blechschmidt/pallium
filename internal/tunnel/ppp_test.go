package tunnel

import (
	"slices"
	"testing"
)

func TestParsePPPOptions(t *testing.T) {
	for content, want := range map[string][]string{
		"":                                     nil,
		" \n\t\r\n# comment":                   nil,
		"noauth persist\nmtu 1492":             {"noauth", "persist", "mtu", "1492"},
		"#noauth\n  # user \"x\"\nlock #a b\n": {"lock"},
		"user a#b":                             {"user", "a#b"},
		`user "John Doe" password 'a "b" #c'`:  {"user", "John Doe", "password", `a "b" #c`},
		`user John" "Doe ""`:                   {"user", "John Doe", ""},
		`user John\ Doe \#1 \"x\" "a\"b"`:      {"user", "John Doe", "#1", `"x"`, `a"b`},
		"noauth \\\n  persist us\\\ner":        {"noauth", "persist", "user"},
		"user \"two\nlines\" lock":             {"user", "two\nlines", "lock"},
		"user \"open":                          {"user", "open"},
		"lock\\":                               {`lock\`},
	} {
		var got []string
		for _, word := range parsePPPOptions(content).words {
			got = append(got, word.text)
		}
		if !slices.Equal(got, want) {
			t.Errorf("got %q for %q, want %q", got, content, want)
		}
	}
}

func TestAdaptPPPOptions(t *testing.T) {
	for content, want := range map[string]string{
		"noauth\nnodefaultroute # not on the host\nuser \"a\"\n": "noauth\ndefaultroute # not on the host\nuser \"a\"\n",
		"-defaultroute noauth nodefaultroute":                    "defaultroute noauth defaultroute",
		"\"nodefaultroute\"\nlock":                               "defaultroute\nlock",
	} {
		if got, changed := parsePPPOptions(content).adapt(); got != want || !changed {
			t.Errorf("got %q (%v) for %q, want %q", got, changed, content, want)
		}
	}
	for _, content := range []string{"", "noauth\n#nodefaultroute\ndefaultroute\nreplacedefaultroute\nnodefaultroute6\n"} {
		if got, changed := parsePPPOptions(content).adapt(); got != content || changed {
			t.Errorf("got %q (%v) for %q, want no change", got, changed, content)
		}
	}
}

func TestPPPDevice(t *testing.T) {
	existing := []string{"eth0", "eth0.7", "wan", "user"}
	exists := func(name string) bool { return slices.Contains(existing, name) }
	for name, test := range map[string]struct{ content, want string }{
		// This is what the former version of pallium has expected.
		"with the plugin": {"plugin rp-pppoe.so eth0\nuser \"alice\"\n", "eth0"},
		"new plugin":      {"noauth\nplugin pppoe.so eth0.7", "eth0.7"},
		"path of plugin":  {"plugin /usr/lib64/pppd/2.4.9/rp-pppoe.so eth0 noauth", "eth0"},
		"same line":       {"noauth plugin rp-pppoe.so eth0 persist", "eth0"},
		// The program pppoeconf has created such files.
		"prefix":            {"noauth\npersist\nplugin rp-pppoe.so\nnic-eth0\nuser \"alice\"\n", "eth0"},
		"prefix in line":    {"plugin rp-pppoe.so nic-eth1", "eth1"},
		"prefix after more": {"plugin rp-pppoe.so rp_pppoe_service internet nic-eth0", "eth0"},
		// This is the example in the documentation of pppd.
		"own line":            {"user \"alice\"\n\n# The plugin\nplugin pppoe.so\n\n# The modem\n  eth0  # cable\n\nnoipdefault\n", "eth0"},
		"plugin in options":   {"user alice\neth0\nnoauth", "eth0"},
		"unusual name":        {"plugin rp-pppoe.so\nwan", "wan"},
		"value of an option":  {"plugin rp-pppoe.so\nlinkname wan\nuser user\neth0", "eth0"},
		"option of plugin":    {"plugin rp-pppoe.so pppoe-verbose\neth0", "eth0"},
		"only an option":      {"plugin rp-pppoe.so pppoe-verbose\nnoauth", ""},
		"missing interface":   {"noauth\nplugin rp-pppoe.so enp3s0\nlock", "enp3s0"},
		"existing is better":  {"plugin rp-pppoe.so persist\neth0", "eth0"},
		"comment":             {"#plugin rp-pppoe.so eth0\n", ""},
		"no interface":        {"plugin rp-pppoe.so\nnoauth\n", ""},
		"other plugin":        {"plugin pppol2tp.so eth9\n", ""},
		"other program":       {"pty \"pppoe -I eth0 -T 80\"\nnoauth\n", ""},
		"missing in own line": {"plugin rp-pppoe.so\nnoauth\nenp3s0", "enp3s0"},
		"existing after it":   {"enp3s0\nplugin rp-pppoe.so\neth0", "eth0"},
		"unknown name":        {"plugin rp-pppoe.so\nlan7\nendpoint\nens", ""},
		"impossible name":     {"plugin rp-pppoe.so an-extremely-long-word", ""},
		"plugin without name": {"plugin", ""},
		"empty":               {"", ""},
	} {
		if got := parsePPPOptions(test.content).device(exists); got != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

func TestPPPPlugin(t *testing.T) {
	for content, want := range map[string]bool{
		"plugin rp-pppoe.so eth0": true, "noauth\nplugin\n/usr/lib/pppd/2.5.2/pppoe.so": true, "": false, "plugin": false,
		"#plugin rp-pppoe.so": false, "plugin pppol2tp.so": false, "pty \"pppoe -I eth0\"": false, "rp-pppoe.so": false,
	} {
		if got := parsePPPOptions(content).usesPlugin(); got != want {
			t.Errorf("%q: got %v, want %v", content, got, want)
		}
	}
}
