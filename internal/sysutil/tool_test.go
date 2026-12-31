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
	setInstallation(t, filepath.Join(directory, "nothing/bin"))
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

// setInstallation changes where install.sh would have installed pallium.
func setInstallation(t *testing.T, binaries string) {
	original := installedBinaries
	t.Cleanup(func() { installedBinaries = original })
	installedBinaries = binaries
}

// TestLookupCompanion checks the search for programs that have been installed together with pallium.
func TestLookupCompanion(t *testing.T) {
	directory := t.TempDir()
	for name, mode := range map[string]fs.FileMode{
		"usr/bin/pallium": 0o755, "usr/lib/pallium/runsc": 0o755, "usr/lib/pallium/plain": 0o644, "usr/lib/pallium/tor": 0o755,
		"local/bin/other": 0o755, "local/lib/pallium/runsc": 0o755, "path/runsc": 0o755, "path/plain": 0o755, "path/tor": 0o755, "path/nft": 0o755,
	} {
		file := filepath.Join(directory, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, nil, mode)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", filepath.Join(directory, "path"))
	setInstallation(t, filepath.Join(directory, "nothing/bin"))
	defer func(original func() (string, error)) { ownExecutable = original }(ownExecutable)
	executable := filepath.Join(directory, "usr/bin/pallium")
	ownExecutable = func() (string, error) { return executable, nil }
	expect := func(t *testing.T, tool, want string) {
		t.Helper()
		got, err := LookupTool(tool, map[string]string{"tor": "tor"})
		if err != nil || got != filepath.Join(directory, want) {
			t.Errorf("%s: got %s (%v), want %s", tool, got, err, want)
		}
	}
	expect(t, "runsc", "usr/lib/pallium/runsc")
	expect(t, "nft", "path/nft")
	expect(t, "plain", "path/plain") // The other one is not executable.
	expect(t, "tor", "path/tor")     // The user prefers the program of the system.
	t.Chdir(filepath.Join(directory, "path"))
	expect(t, "./runsc", "path/runsc")

	t.Run("permissions", func(t *testing.T) {
		for _, name := range []string{"usr", "usr/lib", "usr/lib/pallium"} {
			for _, mode := range []fs.FileMode{0o775, 0o757, 0o777 | fs.ModeSticky} {
				if err := os.Chmod(filepath.Join(directory, name), mode); err != nil {
					t.Fatal(err)
				}
				expect(t, "runsc", "path/runsc") // Another user could have created the directory.
			}
			if err := os.Chmod(filepath.Join(directory, name), 0o755); err != nil {
				t.Fatal(err)
			}
			expect(t, "runsc", "usr/lib/pallium/runsc")
		}
	})
	t.Run("group", func(t *testing.T) { // as in /usr/local on some systems with Debian
		chmod := func(name string, mode fs.FileMode) {
			t.Helper()
			if err := os.Chmod(filepath.Join(directory, name), mode); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"usr", "usr/lib", "usr/lib/pallium"} {
			chmod(name, 0o775)
			expect(t, "runsc", "path/runsc")
			chmod("usr/bin", 0o775) // The group could also replace pallium.
			expect(t, "runsc", "usr/lib/pallium/runsc")
			chmod("usr/bin", 0o775|fs.ModeSticky)
			expect(t, "runsc", "path/runsc")
			chmod("usr/bin", 0o775)
			chmod(name, 0o777)
			expect(t, "runsc", "path/runsc")
			chmod(name, 0o775)
			if os.Getuid() == 0 { // Only root can always change the group of a file.
				if err := os.Chown(filepath.Join(directory, name), -1, 12345); err != nil {
					t.Fatal(err)
				}
				expect(t, "runsc", "path/runsc")
				if err := os.Chown(filepath.Join(directory, name), -1, 0); err != nil {
					t.Fatal(err)
				}
			}
			chmod(name, 0o755)
			chmod("usr/bin", 0o755)
		}
	})
	t.Run("owner", func(t *testing.T) {
		if os.Getuid() != 0 {
			t.Skip("only root can change the owner of a file")
		}
		const other = 12345
		chown := func(name string, uid int) {
			t.Helper()
			if err := os.Chown(filepath.Join(directory, name), uid, -1); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"usr", "usr/lib", "usr/lib/pallium"} {
			chown(name, other)
			expect(t, "runsc", "path/runsc")
			chown("usr/bin/pallium", other) // This user could also replace pallium.
			expect(t, "runsc", "usr/lib/pallium/runsc")
			chown("usr/bin/pallium", 0)
			chown(name, 0)
		}
	})
	t.Run("without a bundle", func(t *testing.T) {
		executable = filepath.Join(directory, "path/pallium")
		expect(t, "runsc", "path/runsc")
		ownExecutable = func() (string, error) { return "", errors.New("unknown") }
		expect(t, "runsc", "path/runsc")
	})
	t.Run("install.sh", func(t *testing.T) { // The user has compiled pallium, but install.sh has installed the other programs.
		setInstallation(t, filepath.Join(directory, "local/bin"))
		executable = filepath.Join(directory, "path/pallium")
		ownExecutable = func() (string, error) { return executable, nil }
		expect(t, "runsc", "local/lib/pallium/runsc")
		expect(t, "nft", "path/nft")
		expect(t, "tor", "path/tor")
		executable = filepath.Join(directory, "usr/bin/pallium")
		expect(t, "runsc", "usr/lib/pallium/runsc") // These programs belong to this executable.
		executable = filepath.Join(directory, "path/pallium")
		if os.Getuid() == 0 { // Only root can change the owner of a file.
			const unknown = 65534 // Root of the host has this number in the user namespace of a session.
			for _, step := range []struct{ name, want string }{
				{"local/lib/pallium", "path/runsc"}, {"local/bin", "local/lib/pallium/runsc"}, {"local/lib", "local/lib/pallium/runsc"},
				{"local", "local/lib/pallium/runsc"},
			} {
				if err := os.Chown(filepath.Join(directory, step.name), unknown, -1); err != nil {
					t.Fatal(err)
				}
				expect(t, "runsc", step.want)
			}
		}
		if err := os.Chmod(filepath.Join(directory, "local/lib"), 0o757); err != nil {
			t.Fatal(err)
		}
		expect(t, "runsc", "path/runsc") // Another user could have created the directory.
	})
}
