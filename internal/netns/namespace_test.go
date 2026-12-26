package netns

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/reexec"
)

// TestCreateError checks that nothing is left after an error. The integration tests cover the success.
func TestCreateError(t *testing.T) {
	directory := t.TempDir()
	for _, test := range []struct {
		name   string
		config Config
		want   string
	}{
		{"mount", Config{Mounts: []Mount{{Target: "usr"}}}, "cannot create the namespaces: cannot mount  at usr: the target must be an absolute path"},
		{"file", Config{Files: map[string][]byte{"/usr/x": nil}}, "cannot create the namespaces: cannot replace /usr/x, because it is not in /etc"},
		{"no overlay", Config{Files: map[string][]byte{"/etc/x": nil}},
			"cannot create the namespaces: files in /etc can only be replaced if there is a directory for the changes"},
		{"directory", Config{EtcDir: filepath.Join(directory, "missing")},
			"cannot create the namespaces: mkdir " + directory + "/missing/upper: no such file or directory"},
	} {
		if n, err := Create(t.Context(), test.config); err == nil || err.Error() != test.want {
			t.Errorf("%s: got (%v, %v), want the error %q", test.name, n, err, test.want)
		}
	}
	// This either fails, because the user may not create namespaces, or because of the missing source.
	n, err := Create(t.Context(), Config{
		UserNamespace: true, EtcDir: directory, Mounts: []Mount{{Source: "/nonexistent", Target: "/mnt"}},
	})
	if err == nil || !strings.HasPrefix(err.Error(), "cannot create the namespaces: ") {
		t.Errorf("got (%v, %v), want an error", n, err)
	}
	if !errors.Is(err, fs.ErrPermission) && !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got the error %v", err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) > 0 {
		t.Errorf("the directory still contains %v (%v)", entries, err)
	}
}

// TestInitOutsideOfNamespaces checks that the init process does not start where it could end all other processes.
func TestInitOutsideOfNamespaces(t *testing.T) {
	out, err := reexec.Command(initRole).CombinedOutput()
	if want := "Error: this command is for the internal use of pallium\n"; err == nil || string(out) != want {
		t.Errorf("got %q (%v), want %q", out, err, want)
	}
}
