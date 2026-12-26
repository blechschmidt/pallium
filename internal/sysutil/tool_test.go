package sysutil

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLookupTool(t *testing.T) {
	directory := t.TempDir()
	path, other, system := filepath.Join(directory, "path"), filepath.Join(directory, "other"), filepath.Join(directory, "system")
	for name, mode := range map[string]fs.FileMode{
		"path/openvpn": 0o755, "path/tor": 0o755, "path/plain": 0o644, "other/tor": 0o755, "system/nft": 0o755,
		"system/openvpn": 0o755,
	} {
		file := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", path)
	t.Chdir(directory)
	defer func(original []string) { systemDirectories = original }(systemDirectories)
	systemDirectories = []string{system}
	missing := filepath.Join(other, "missing")
	replacements := map[string]string{
		"tor": filepath.Join(other, "tor"), "ssh": "openvpn", "xpra": "unknown", "runsc": missing, "tun2socks": "nft",
	}

	for _, test := range []struct {
		name    string
		tool    string
		want    string
		wantErr string
		wantIs  error
	}{
		{name: "PATH", tool: "openvpn", want: filepath.Join(path, "openvpn")},
		{name: "system_directory", tool: "nft", want: filepath.Join(system, "nft")},
		{name: "relative_path", tool: "./other/tor", want: filepath.Join(other, "tor")},
		{name: "global_config/path", tool: "tor", want: filepath.Join(other, "tor")},
		{name: "global_config/name", tool: "ssh", want: filepath.Join(path, "openvpn")},
		{name: "global_config/system_directory", tool: "tun2socks", want: filepath.Join(system, "nft")},
		{
			name: "global_config/missing_name", tool: "xpra", wantIs: exec.ErrNotFound,
			wantErr: `cannot find unknown, which the global configuration sets as the path of the program "xpra": ` +
				`executable file not found in $PATH`,
		},
		{
			name: "global_config/missing_path", tool: "runsc", wantIs: fs.ErrNotExist,
			wantErr: `cannot find ` + missing + `, which the global configuration sets as the path of the program ` +
				`"runsc": stat ` + missing + `: no such file or directory`,
		},
		{
			name: "missing", tool: "slirp4netns", wantIs: exec.ErrNotFound,
			wantErr: `the program "slirp4netns" is needed, but it is not installed: executable file not found in $PATH`,
		},
		{
			name: "missing/not_executable", tool: "plain", wantIs: exec.ErrNotFound,
			wantErr: `the program "plain" is needed, but it is not installed: executable file not found in $PATH`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := LookupTool(test.tool, replacements)
			message := ""
			if err != nil {
				message = err.Error()
			}
			if got != test.want || message != test.wantErr || !errors.Is(err, test.wantIs) {
				t.Errorf("got (%q, %q), want (%q, %q)", got, message, test.want, test.wantErr)
			}
		})
	}
}
