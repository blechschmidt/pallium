package sandbox

import (
	"fmt"
	"os"
	"os/user"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
)

func TestFindAccount(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	virtual := &config.VirtualUser{Name: "jane"}
	for name, test := range map[string]struct {
		config config.Sandbox
		want   Account
	}{
		"current user":   {config.Sandbox{}, Account{UID: uid, GID: gid}},
		"only paths":     {config.Sandbox{Paths: &config.Paths{}}, Account{OwnFiles: true, UID: uid, GID: gid}},
		"virtual user":   {config.Sandbox{VirtualUser: virtual}, Account{Name: "jane", Home: "/home/jane", OwnFiles: true, UID: uid, GID: gid}},
		"temporary user": {config.Sandbox{VirtualUser: &config.VirtualUser{Name: "$tmp"}}, Account{Name: "tmp", Home: "/home/tmp", OwnFiles: true, UID: uid, GID: gid}},
		"other user":     {config.Sandbox{User: "root"}, Account{User: &netns.User{}, Name: "root", Home: "/root"}},
		"both":           {config.Sandbox{User: "root", VirtualUser: virtual}, Account{User: &netns.User{}, Name: "jane", Home: "/home/jane", OwnFiles: true}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := FindAccount(test.config)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got.Shell, "/") {
				t.Errorf("got the shell %q", got.Shell)
			}
			got.Shell = ""
			if got.User != nil {
				if !slices.Contains(got.User.Groups, 0) {
					t.Errorf("got the groups %v of root", got.User.Groups)
				}
				got.User.Groups = nil // Some distributions put root in further groups.
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %+v, want %+v", got, test.want)
			}
		})
	}
	t.Run("unknown user", func(t *testing.T) {
		const want = `cannot find the user "pallium-missing"`
		if account, err := FindAccount(config.Sandbox{User: "pallium-missing"}); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("got (%+v, %v), want the error %q", account, err, want)
		}
	})
	t.Run("groups", func(t *testing.T) {
		current, err := user.Current()
		if err != nil {
			t.Skip("the current user is unknown:", err)
		}
		if _, err := user.Lookup(current.Username); err != nil {
			t.Skip("the current user has no entry in /etc/passwd:", err)
		}
		got, err := FindAccount(config.Sandbox{User: current.Username})
		if err != nil {
			t.Fatal(err)
		}
		if u := got.User; u.UID != uid || strconv.Itoa(u.GID) != current.Gid || !slices.Contains(u.Groups, u.GID) || !slices.IsSorted(u.Groups) {
			t.Errorf("got %+v, want %+v", u, current)
		}
	})
}

func TestShellOf(t *testing.T) {
	const passwd = "root:x:0:0:root:/root:/bin/bash\nshort:x:1\n\njohn:x:1000:1000:John,,,:/home/john:/usr/bin/fish\nnone:x:1001:1001::/:\nlast:x:1002:1002::/:/bin/zsh"
	for uid, want := range map[int]string{
		0: "/bin/bash", 1: "/bin/other", 1000: "/usr/bin/fish", 1001: "/bin/sh", 1002: "/bin/zsh", 100: "/bin/other", 10000: "/bin/other",
	} {
		if got := shellOf(uid, passwd, "/bin/other"); got != want {
			t.Errorf("user %d: got %s, want %s", uid, got, want)
		}
	}
	if got := shellOf(5, "", ""); got != "/bin/sh" {
		t.Errorf("without any information: got %s", got)
	}
}

func TestAccountFiles(t *testing.T) {
	account := Account{Name: "jane", Home: "/home/jane", UID: 1000, GID: 100, Shell: "/bin/bash"}
	want := map[string]string{
		"/etc/passwd": "jane:x:1000:100::/home/jane:/bin/bash\n", "/etc/group": "jane:x:100:\n", "/etc/hostname": "computer\n",
	}
	files := account.files("computer")
	if len(files) != len(want) {
		t.Errorf("got %d files, want %d", len(files), len(want))
	}
	for path, content := range want {
		if file := files[path]; string(file.Content) != content || file.Mode != 0o644 {
			t.Errorf("%s: got %q with the mode %v, want %q", path, file.Content, file.Mode, content)
		}
	}
}

func TestEnvironment(t *testing.T) {
	env := []string{
		"PATH=/bin", "HOME=/home/john", "USER=john", "LOGNAME=john", "SHELL=/bin/fish", "XDG_CONFIG_HOME=/home/john/c", "XDG_DATA_HOME=/x",
		"XDG_CACHE_HOME=/x", "XDG_STATE_HOME=/x", "XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:x", "PWD=/home/john", "OLDPWD=/", "HOMEPAGE=http://x",
		"LANG=C", "DISPLAY=:0", "USER=again",
	}
	remaining := []string{
		"PATH=/bin", "SHELL=/bin/fish", "XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:x", "HOMEPAGE=http://x", "LANG=C",
		"DISPLAY=:0",
	}
	for name, test := range map[string]struct {
		account Account
		want    []string
	}{
		"current user": {Account{UID: 1000, Shell: "/bin/zsh"}, env},
		"virtual user": {
			Account{Name: "jane", Home: "/home/jane", UID: 1000, Shell: "/bin/zsh"},
			append(slices.Clone(remaining), "HOME=/home/jane", "USER=jane", "LOGNAME=jane"),
		},
		"other user": {
			Account{User: &netns.User{UID: 5}, Name: "games", Home: "/usr/games", UID: 5, Shell: "/usr/sbin/nologin"},
			append([]string{"PATH=/bin", "HOMEPAGE=http://x", "LANG=C", "DISPLAY=:0"}, "HOME=/usr/games", "USER=games", "LOGNAME=games", "SHELL=/usr/sbin/nologin"),
		},
		"root without files": {Account{User: &netns.User{UID: 5}, Name: "games", Home: "/usr/games", UID: 5, Shell: "/bin/sh"}.Root("/bin/fish"), env},
	} {
		t.Run(name, func(t *testing.T) {
			before := slices.Clone(env)
			if got := test.account.Environment(env); !slices.Equal(got, test.want) {
				t.Errorf("got  %q\nwant %q", got, test.want)
			}
			if !slices.Equal(env, before) {
				t.Error("the original environment has changed")
			}
		})
	}
}

func TestRoot(t *testing.T) {
	const common = "HOME=/ USER=root LOGNAME=root SHELL=%s PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	account := Account{User: &netns.User{UID: 5}, Name: "jane", Home: "/home/jane", UID: 5, Shell: "/usr/sbin/nologin", OwnFiles: true}
	for shell, want := range map[string]string{
		"/bin/fish": "/bin/fish", "/usr/local/bin/zsh": "/usr/local/bin/zsh", "": "/bin/sh", "bash": "/bin/sh",
		// Programs in the sandbox could create these files.
		"/home/jane/bin/fish": "/bin/sh", "/tmp/sh": "/bin/sh", "/usr/bin/../../tmp/sh": "/bin/sh", "/usr/bin/tools/sh": "/bin/sh",
	} {
		root := account.Root(shell)
		env := root.Environment([]string{
			"TERM=xterm", "COLORTERM=truecolor", "LANG=en_US.UTF-8", "LC_TIME=C", "HOME=/home/john", "PATH=/home/jane/bin:/bin", "SHELL=" + shell,
			"BASH_ENV=/tmp/x", "ENV=/tmp/x", "LD_PRELOAD=/tmp/x", "PROMPT_COMMAND=/tmp/x", "XDG_CONFIG_HOME=/home/jane", "ZDOTDIR=/tmp", "DISPLAY=:0",
			"LC_ALL=/tmp/x", "TERMINFO=/tmp", "PWD=/tmp", "BASH_FUNC_ls%%=() { /tmp/x; }", "LC=x", "FOO=bar",
		})
		if got, want := strings.Join(env, " "), "TERM=xterm COLORTERM=truecolor LANG=en_US.UTF-8 LC_TIME=C "+fmt.Sprintf(common, want); got != want {
			t.Errorf("%q: got the environment\n%s, want\n%s", shell, got, want)
		}
		if root.Home != "/" || root.Shell != want || root.User != nil {
			t.Errorf("%q: got %+v", shell, root)
		}
	}
}
