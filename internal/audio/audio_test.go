package audio

import (
	"cmp"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

func TestEnvironment(t *testing.T) {
	env := []string{"PULSE_SERVER=tcp:a", "PULSE_COOKIE=/c", "PULSE_RUNTIME_PATH=/r", "PULSE_SINK=headset", "PULSE_SERVER_X=1", "HOME=/"}
	original := slices.Clone(env)
	if got := (Access{}).Environment(env); !slices.Equal(got, original) {
		t.Errorf("without sound, the environment is %q", got)
	}
	got := Access{Server: "unix:/run/native"}.Environment(env)
	if want := []string{"PULSE_SINK=headset", "PULSE_SERVER_X=1", "HOME=/", "PULSE_SERVER=unix:/run/native"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if !slices.Equal(env, original) {
		t.Errorf("the original environment has changed: %q", env)
	}
}

func TestStart(t *testing.T) {
	mask := unix.Umask(0) // The permissions must not depend on it.
	defer unix.Umask(mask)
	d := &daemon{serve: echo}
	daemonPath := d.listen(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(daemonPath, link); err != nil {
		t.Fatal(err)
	}
	private := func(path string) netns.Mount {
		return netns.Mount{Source: "pallium", Target: path, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV, Options: map[string]string{"mode": "0700"}}
	}
	replacement := private("/run/user/1/pallium")
	replacement.Flags |= unix.MS_NOEXEC
	replacement.Options = map[string]string{"mode": "0711"}
	for name, test := range map[string]struct {
		programs sandbox.Account
		gvisor   bool
		address  string // of the daemon; the default is its path
		server   string
		mounts   []netns.Mount // An empty source is the socket of the proxy.
		guest    *netns.GuestSocket
	}{
		"files of the host": {
			server: "/run/user/1/pallium/pulse/native",
			mounts: []netns.Mount{
				replacement, private("/run/user/1/pallium/pulse"), {Target: "/run/user/1/pallium/pulse/native"},
				{Target: daemonPath, SkipMissing: true, Exact: true}, // The user could replace it by a link to another file.
			},
		},
		"link": {
			address: link, server: "/run/user/1/pallium/pulse/native",
			mounts: []netns.Mount{
				replacement, private("/run/user/1/pallium/pulse"), {Target: "/run/user/1/pallium/pulse/native"},
				{Target: daemonPath, SkipMissing: true, Exact: true},
			},
		},
		"own files": {
			programs: sandbox.Account{OwnFiles: true, RuntimeDir: "/run/user/1000"}, server: "/run/user/1000/pulse/native",
			mounts: []netns.Mount{private("/run/user/1000/pulse"), {Target: "/run/user/1000/pulse/native"}},
		},
		"gVisor": {
			programs: sandbox.Account{OwnFiles: true, RuntimeDir: "/run/user/1000"}, gvisor: true, server: "/run/user/1000/pulse/native",
			mounts: []netns.Mount{private("/run/user/1000/pulse"), {Target: "/run/user/1000/pulse/host"}},
			guest:  &netns.GuestSocket{Path: "/run/user/1000/pulse/native", Target: "/run/user/1000/pulse/host"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			setEnvironment(t, "PULSE_SERVER=unix:"+cmp.Or(test.address, daemonPath))
			directory, cleanup := t.TempDir(), new(sysutil.Cleanup)
			defer cleanup.Run()
			sound, err := Start(t.Context(), Settings{
				Owner: currentUser, Programs: test.programs, GVisor: test.gvisor, Directory: directory, RuntimeDir: "/run/user/1/pallium",
			}, cleanup)
			if err != nil {
				t.Fatal(err)
			}
			socket := filepath.Join(directory, "audio/native")
			for i := range test.mounts {
				if m := &test.mounts[i]; m.Source == "" {
					m.Source, m.Original = socket, true
				}
			}
			if want := (Sound{Access: Access{"unix:" + test.server}, Mounts: test.mounts, GuestSocket: test.guest}); !reflect.DeepEqual(sound, want) {
				t.Errorf("got %+v, want %+v", sound, want)
			}
			for path, want := range map[string]fs.FileMode{socket: fs.ModeSocket | 0o600, filepath.Dir(socket): fs.ModeDir | 0o700} {
				if info, err := os.Stat(path); err != nil || info.Mode() != want {
					t.Errorf("%s has the mode %v (%v), want %v", path, info.Mode(), err, want)
				}
			}
			conn := dial(t, socket)
			logIn(t, conn, d, 35, make([]byte, cookieSize))
			if err := cleanup.Run(); err != nil {
				t.Error(err)
			}
			if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil || os.IsTimeout(err) {
				t.Errorf("the connection has survived the cleanup: %d bytes (%v)", n, err)
			}
			if _, err := net.Dial("unix", socket); err == nil {
				t.Error("the proxy has survived the cleanup")
			}
		})
	}
	t.Run("no daemon", func(t *testing.T) {
		setEnvironment(t, "PULSE_SERVER=/missing")
		directory := t.TempDir()
		_, err := Start(t.Context(), Settings{Owner: currentUser, Directory: directory}, new(sysutil.Cleanup))
		if err == nil || !strings.HasPrefix(err.Error(), "cannot provide sound: the PulseAudio daemon of the user is not running") {
			t.Errorf("got the error %v", err)
		}
		if entries, err := os.ReadDir(directory); err != nil || len(entries) > 0 {
			t.Errorf("got the files %v (%v)", entries, err)
		}
	})
}

func TestListenLongPath(t *testing.T) {
	directory := filepath.Join(t.TempDir(), strings.Repeat("long", 30))
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := listen(filepath.Join(directory, "native"), nil)
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()
	if _, err := listen(filepath.Join(directory, "missing/native"), nil); err == nil {
		t.Error("a missing directory is no error")
	}
}
