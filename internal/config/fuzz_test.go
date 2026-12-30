package config

import (
	"reflect"
	"testing"
)

// FuzzParse makes sure that no document causes a panic, and that the configuration of a valid profile is complete.
func FuzzParse(f *testing.F) {
	f.Setenv("SHELL", testShell)
	for _, document := range []string{
		`{}`,
		`{"chain": [{"type": "tor", "dns": ["tcp://192.0.2.1:53", "::1"], "timeout": 1.5, "tor_args": ["a"]}]}`,
		`{"network": {"bridge": {"name": "br0", "routes": ["10.0.0.0/8"], "eth_bridge": {"devices": ["eth0"]}}}}`,
		`{"network": {"chain": [{"type": "script", "path": ["a"], "b": 1}], "kill_switch": false, "routes": null}}`,
		`{"network": {"port_forwarding": {"local": ["tcp://127.0.0.1:1:127.0.0.1:2"]}}}`,
		`{"sandbox": {"virtuser": {"name": "$tmp", "skeleton": false}, "files": {"bind": [["/a", "/b"]]}, "gui": true}}`,
		`{"run": {"command": ["a", "b"], "quiet": true}}`,
		`{"chain": [{"type": "socks", "address": "[::1]:1080", "username": "a", "password": "b", "version": 4}]}`,
		"chain:\n  - &a {type: ssh, destination: b, dns: [::1]}\n  - <<: *a\n    timeout: 2\nrun: {quiet: false}\n",
	} {
		f.Add([]byte(document))
	}
	f.Fuzz(func(t *testing.T, document []byte) {
		profile, err := Parse(document)
		if err != nil {
			if err.Error() == "" {
				t.Error("the error has no message")
			}
			return
		}
		again, err := New(profile.Config)
		if err != nil {
			t.Fatalf("the configuration of a valid profile is invalid: %v", err)
		}
		if !reflect.DeepEqual(again.Config, profile.Config) {
			t.Errorf("the configuration changed from\n%s to\n%s", dump(t, profile.Config), dump(t, again.Config))
		}
	})
}
