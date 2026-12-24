package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestGlobalConfig(t *testing.T) {
	uid := uint32(os.Getuid())
	for _, test := range []struct {
		name    string
		content string
		mode    os.FileMode
		owner   uint32
		want    Global
		wantErr string // The text PATH stands for the path of the file.
	}{
		{
			name: "programs", content: `{"paths": {"tor": "/opt/tor/bin/tor", "tun2socks": "tun2socks-custom"}}`, mode: 0o644,
			owner: uid,
			want:  Global{Programs: map[string]string{"tor": "/opt/tor/bin/tor", "tun2socks": "tun2socks-custom"}},
		},
		{name: "no programs", content: `{}`, mode: 0o600, owner: uid, want: Global{Programs: map[string]string{}}},
		{
			name: "unknown property", content: `{"path": {}}`, mode: 0o400, owner: uid,
			want: Global{
				Programs: map[string]string{}, Warnings: []string{"path: unknown property (supported: paths)"},
			},
		},
		{
			name: "other owner", content: `{}`, mode: 0o644, owner: uid + 1,
			wantErr: "cannot read the global configuration: PATH must be a file that belongs to root and that only root can " +
				"write to (chmod 644)",
		},
		{
			name: "writable for the group", content: `{}`, mode: 0o664, owner: uid,
			wantErr: "cannot read the global configuration: PATH must be a file that belongs to root and that only root can " +
				"write to (chmod 644)",
		},
		{
			name: "writable for everybody", content: `{}`, mode: 0o646, owner: uid,
			wantErr: "cannot read the global configuration: PATH must be a file that belongs to root and that only root can " +
				"write to (chmod 644)",
		},
		{
			name: "executable", content: `{}`, mode: 0o755, owner: uid,
			wantErr: "cannot read the global configuration: PATH must be a file that belongs to root and that only root can " +
				"write to (chmod 644)",
		},
		{
			name: "syntax", content: `{`, mode: 0o644, owner: uid,
			wantErr: "invalid global configuration PATH: invalid JSON in line 1, column 2: unexpected EOF",
		},
		{
			name: "invalid programs", mode: 0o644, owner: uid,
			content: `{"paths": {"tor": 1, "ssh": "bin/ssh", "openvpn": "", "xpra": "/usr/bin/xpra"}}`,
			wantErr: "invalid global configuration PATH: paths.tor: must be a string, not a number\n" +
				"paths.ssh: must be an absolute path or the name of a program\n" +
				"paths.openvpn: must be an absolute path or the name of a program",
		},
		{
			name: "no object", content: `{"paths": []}`, mode: 0o644, owner: uid,
			wantErr: "invalid global configuration PATH: paths: must be an object, not an array",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "global.json")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, test.mode); err != nil {
				t.Fatal(err)
			}
			got, err := loadGlobal(path, test.owner)
			if test.wantErr != "" {
				if want := strings.ReplaceAll(test.wantErr, "PATH", path); err == nil || err.Error() != want {
					t.Errorf("got the error %q, want %q", err, want)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Errorf("got (%+v, %v), want %+v", got, err, test.want)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		got, err := loadGlobal(filepath.Join(t.TempDir(), "global.json"), uid)
		if err != nil || !reflect.DeepEqual(got, Global{}) {
			t.Errorf("got (%+v, %v), want an empty configuration", got, err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		if got, err := loadGlobal(t.TempDir(), uid); err == nil {
			t.Errorf("got %+v for a directory, want an error", got)
		}
	})
}
