package gvisor

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestFind(t *testing.T) {
	if _, err := os.Stat("/usr/local/lib/pallium/runsc"); err == nil {
		t.Skip("install.sh has installed gVisor, which takes precedence over PATH")
	}
	directory := t.TempDir()
	for name, mode := range map[string]fs.FileMode{
		"old/runsc": 0o755, "new/runsc": 0o755, "new/gvisor-bin/runsc-sentry": 0o755, "other/runsc": 0o755, "wrong/runsc": 0o755, "wrong/gvisor-bin": 0o644,
	} {
		path := filepath.Join(directory, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, nil, mode)); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"link/runsc": "../new/runsc", "both/runsc": "../new/runsc", "both/gvisor-bin": "../other"} {
		path := filepath.Join(directory, link)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.Symlink(target, path)); err != nil {
			t.Fatal(err)
		}
	}
	for name, companions := range map[string]string{
		"old": "", "new": "new/gvisor-bin", "wrong": "", "link": "new/gvisor-bin",
		"both": "both/gvisor-bin", // runsc looks next to its own path first.
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PATH", filepath.Join(directory, name))
			want := Installation{Runsc: filepath.Join(directory, name, "runsc")}
			if companions != "" {
				want.Companions = filepath.Join(directory, companions)
			}
			if got, err := Find(nil); err != nil || got != want {
				t.Errorf("got %+v (%v), want %+v", got, err, want)
			}
			t.Setenv("PATH", "")
			if got, err := Find(map[string]string{"runsc": want.Runsc}); err != nil || got != want {
				t.Errorf("got %+v (%v) from the global configuration, want %+v", got, err, want)
			}
		})
	}
	t.Setenv("PATH", "/nonexistent")
	const want = `the program "runsc" is needed, but it is not installed: executable file not found in $PATH`
	if _, err := Find(nil); !errors.Is(err, exec.ErrNotFound) || err.Error() != want {
		t.Errorf("got the error %v, want %s", err, want)
	}
}

func TestArguments(t *testing.T) {
	layout := Layout{Root: "/guest", Bundle: "/bundle", State: "/state"}
	files := []File{{Runsc: 5, Program: 3}, {Runsc: 6, Program: 0}}
	for _, test := range []struct {
		got  []string
		want string
	}{
		{
			layout.RunArgs(4),
			"runsc --root=/state --ignore-cgroups --network=host --file-access=shared --overlay2=none --directfs=false --host-uds=all " +
				"run --bundle=/bundle --exec-fd=4 pallium",
		},
		{layout.ExecArgs("/process", 4, files...), "runsc --root=/state exec --process=/process --exec-fd=4 --pass-fd=5:3 --pass-fd=6:0 pallium"},
	} {
		if got := strings.Join(test.got, " "); got != test.want {
			t.Errorf("got %s, want %s", got, test.want)
		}
	}
}

func TestEncode(t *testing.T) {
	for name, test := range map[string]struct {
		process Process
		want    string
	}{
		// Without the lists, runsc would grant some capabilities.
		"no privileges": {
			Process{Args: []string{"program", "a b"}, UID: 1000, GID: 1001, Groups: []int{1001, 4}},
			`{"terminal": false, "user": {"uid": 1000, "gid": 1001, "additionalGids": [1001, 4]}, "args": ["program", "a b"], "env": [], "cwd": "/", "noNewPrivileges": true,
				"capabilities": {"bounding": [], "effective": [], "permitted": [], "inheritable": [], "ambient": []}}`,
		},
		"capabilities of another user": {
			Process{Args: []string{"program"}, UID: 1, GID: 2, Capabilities: []string{"CAP_KILL"}},
			`{"terminal": false, "user": {"uid": 1, "gid": 2}, "args": ["program"], "env": [], "cwd": "/", "noNewPrivileges": true, "capabilities": {
				"bounding": ["CAP_KILL"], "effective": ["CAP_KILL"], "permitted": ["CAP_KILL"], "inheritable": ["CAP_KILL"], "ambient": ["CAP_KILL"]}}`,
		},
		"root": {
			Process{Args: []string{"program"}, Capabilities: []string{"CAP_KILL"}, Terminal: true},
			`{"terminal": true, "user": {"uid": 0, "gid": 0}, "args": ["program"], "env": [], "cwd": "/", "noNewPrivileges": true,
				"capabilities": {"bounding": ["CAP_KILL"], "effective": ["CAP_KILL"], "permitted": ["CAP_KILL"], "inheritable": [], "ambient": []}}`,
		},
	} {
		got, err := test.process.Encode()
		if err != nil {
			t.Fatal(err)
		}
		expectJSON(t, name, got, test.want)
	}
}

func expectJSON(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &gotValue); err != nil || !reflect.DeepEqual(gotValue, wantValue) {
		t.Errorf("%s: got %s (%v), want %s", name, got, err, want)
	}
}

func TestConfiguration(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"directory/tmp", "none", "link", "file"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(os.Symlink("/", root+"/link/tmp"), os.WriteFile(root+"/file/tmp", nil, 0o644)); err != nil {
		t.Fatal(err)
	}
	process := Process{Args: []string{"program"}}
	encoded, err := process.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for name, mounts := range map[string]string{
		// Otherwise, gVisor would put another directory there. It would follow the link.
		"directory": `[{"destination": "/tmp", "type": "bind", "source": "ROOT/tmp", "options": ["rbind", "rw"]}]`,
		"none":      `[]`, "link": `[]`, "file": `[]`,
	} {
		directory := filepath.Join(root, name)
		got, err := Layout{Root: directory}.Configuration(process, "computer")
		if err != nil {
			t.Fatal(err)
		}
		want := `{"ociVersion": "1.0.0", "process": PROCESS, "root": {"path": "ROOT"}, "hostname": "computer", "mounts": MOUNTS}`
		for _, replacement := range [][2]string{{"MOUNTS", mounts}, {"PROCESS", string(encoded)}, {"ROOT", directory}} {
			want = strings.ReplaceAll(want, replacement[0], replacement[1])
		}
		expectJSON(t, name, got, want)
	}
}

func TestCovers(t *testing.T) {
	paths := []string{"/dev", "/dev/video*", "/dev/dri/card0", "/proc/", "/sys/class/net", "/dev//snd", "/usr/../sys"}
	others := []string{"/", "/*", "/device", "/usr/dev", "/dev/null", "/dev/shm", "/dev/pts/", "/home", "/system"}
	if got := slices.DeleteFunc(append(slices.Clone(paths), others...), func(path string) bool { return !Covers(path) }); !slices.Equal(got, paths) {
		t.Errorf("got %q, want %q", got, paths)
	}
}
