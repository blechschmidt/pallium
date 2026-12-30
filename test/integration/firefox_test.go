package integration

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The following tests run firefox_wrapper, which starts a browser with additional settings.

// policies is the content of a file with the settings for Firefox.
type policies struct {
	Policies struct {
		DisableTelemetry bool
		Preferences      map[string]map[string]any
	} `json:"policies"`
}

// TestFirefoxWrapper covers extra/tor-browser/firefox_wrapper.
func TestFirefoxWrapper(t *testing.T) {
	d := newDesktop(t)
	installation := filepath.Join(d.directory, "installation")
	const original = `{"policies": {"DisableTelemetry": true, "Preferences": {"changed": {"Value": 1, "Status": "locked"}, "other": {"Value": 2}}}}`
	d.run(t, "sh", "-ec", `mkdir -p "$0/distribution"; echo "$1" > "$0/distribution/policies.json"; echo original > "$0/file"`, installation, original)
	check := newLeakCheck(t, d.directory)

	t.Run("install_dir", func(t *testing.T) {
		for _, option := range [][]string{{"-d", installation}, {"--install-dir", installation}} {
			cmd := exec.Command("firefox_wrapper", append(option, "-s", "changed", "5", "--setting", "a.b", "true", "-s", "c", "'7'", "sh", "-ec",
				`cat distribution/policies.json; echo changed > file; echo new > distribution/new; cat file distribution/new; mv file moved; id -u`)...)
			cmd.Dir = installation
			got := runCommand(t, cmd, "")
			document, rest, _ := strings.Cut(got.stdout, "changed\nnew\n")
			var settings policies
			if err := json.Unmarshal([]byte(document), &settings); err != nil {
				t.Fatalf("got %+v (%v)", got, err)
			}
			var want policies
			want.Policies.DisableTelemetry = true
			want.Policies.Preferences = map[string]map[string]any{
				"changed": {"Value": 5.0, "Status": "user"}, "a.b": {"Value": true, "Status": "user"}, "c": {"Value": "7", "Status": "user"}, "other": {"Value": 2.0},
			}
			if !reflect.DeepEqual(settings, want) || rest != d.account.Uid+"\n" || got.stderr != "" || got.status != 0 {
				t.Errorf("got %+v", got)
			}
			// Everything only exists as long as the command is running.
			checkFile(t, installation+"/distribution/policies.json", original+"\n")
			checkFile(t, installation+"/file", "original\n")
			expectMissing(t, installation+"/distribution/new")
		}
	})

	t.Run("command", func(t *testing.T) {
		wrapper := func(args ...string) *exec.Cmd {
			return exec.Command("firefox_wrapper", append([]string{"-d", installation}, args...)...)
		}
		runCommand(t, wrapper("sh", "-c", "read line; echo $line-$0-$1; exit 7", "-s", "a b"), "input\n").expect(t, 7, "input--s-a b\n", "")
		runCommand(t, wrapper("sh", "-c", "kill -KILL $$"), "").expect(t, 128+int(syscall.SIGKILL), "", "")
		runCommand(t, wrapper("/missing"), "").expect(t, 1, "", "Error: cannot start /missing: fork/exec /missing: no such file or directory\n")
		// By default, it is Firefox.
		directory := sharedDir(t)
		writeProgram(t, directory+"/firefox", `echo "the browser $#"`)
		t.Setenv("PATH", directory+":"+os.Getenv("PATH"))
		runCommand(t, wrapper(), "").expect(t, 0, "the browser 0\n", "")
	})
	t.Run("missing_policies", func(t *testing.T) {
		// Most installations do not contain any settings. Special characters in the path do not matter.
		directory := filepath.Join(d.directory, `a: b,c\d`)
		d.run(t, "mkdir", "--mode=750", directory)
		cmd := exec.Command("firefox_wrapper", "-d", directory, "-s", "a", "b", "sh", "-c", "stat --format %a .; ls -A . distribution; cat distribution/policies.json")
		cmd.Dir = directory
		runCommand(t, cmd, "").expect(t, 0, "750\n.:\ndistribution\n\ndistribution:\npolicies.json\n"+
			`{"policies":{"Preferences":{"a":{"Value":"b","Status":"user"}}}}`, "")
		d.run(t, "rmdir", directory)
	})
	t.Run("files_of_root", func(t *testing.T) { // They must not appear in the file for the browser.
		if d.credential == nil {
			t.Skip("the current user is not root")
		}
		directory, secret := filepath.Join(d.directory, "links"), filepath.Join(t.TempDir(), "secret")
		writeFile(t, secret, `{"policies": {"secret": 1}}`)
		d.run(t, "sh", "-ec", `mkdir -p "$0/distribution"; ln -s "$1" "$0/distribution/policies.json"`, directory, secret)
		cmd := exec.Command("firefox_wrapper", "-d", directory, "cat", directory+"/distribution/policies.json")
		runCommand(t, cmd, "").expect(t, 1, "", "Error: open "+directory+"/distribution/policies.json: permission denied\n")
		d.run(t, "rm", "-r", directory)
	})
	check.nothingRemains()

	t.Run("setting", func(t *testing.T) {
		b := newBrowserTest(t, d)
		// The browser asks the proxy, although nobody knows this website.
		const page = "http://pallium.test/page"
		b.start(exec.Command("firefox_wrapper", "-s", "network.proxy.type", "1", "-s", "network.proxy.http", "127.0.0.1",
			"-s", "network.proxy.http_port", b.port, "firefox"), page)
		b.waitFor(page)
		b.stop()
	})

	t.Run("tor_browser", func(t *testing.T) { testTorBrowser(t, d) })
}

// testTorBrowser starts a browser that is configured like the Tor Browser. A server takes the place of Tor.
func testTorBrowser(t *testing.T, d *desktop) {
	b := newBrowserTest(t, d)
	tor, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tor.Close()
	const usesTor = "Tor"
	go func() {
		for {
			conn, err := tor.Accept()
			if err != nil {
				return
			}
			b.requests.add(usesTor)
			conn.Close()
		}
	}()
	d.run(t, "sh", "-ec", `echo "$1" > "$0/user.js"`, b.profile, fmt.Sprintf(`
		user_pref("network.proxy.type", 1);
		user_pref("network.proxy.socks", "127.0.0.1");
		user_pref("network.proxy.socks_port", %d);
		user_pref("network.proxy.socks_remote_dns", true);
		user_pref("network.dns.disabled", true);
		user_pref("extensions.torbutton.use_nontor_proxy", false);`, tor.Addr().(*net.TCPAddr).Port))
	launcher := filepath.Join(sharedDir(t), "torbrowser-launcher")
	writeProgram(t, launcher, `[ "$TOR_SKIP_LAUNCH" = 1 ] && exec firefox "$@"`)
	t.Setenv("TOR_SKIP_LAUNCH", "1")
	name, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	page := "http://" + net.JoinHostPort(name, b.port) + "/page"

	b.start(d.command(launcher), page)
	b.waitFor(usesTor)
	b.stop()

	// These are the documented options.
	b.start(exec.Command("firefox_wrapper", "-s", "network.dns.disabled", "false", "-s", "network.proxy.type", "0",
		"-s", "extensions.torbutton.use_nontor_proxy", "true", launcher), page)
	b.waitFor("/page")
	if requests := b.requests.list(); slices.Contains(requests, usesTor) {
		t.Errorf("the browser uses Tor, too: %q", requests)
	}
	b.stop()
}

// browserTest is a web server that is also a proxy, and the browser that uses it.
type browserTest struct {
	t *testing.T
	// port is that of the server, and requests contains the addresses of the pages that somebody has requested.
	port     string
	requests arrivals
	// profile is the directory with the settings of the browser. If it did not exist, the browser would show an error in a window.
	profile string
	browser *frontEnd
}

func newBrowserTest(t *testing.T, d *desktop) *browserTest {
	t.Helper()
	b := &browserTest{t: t, profile: sharedDir(t)}
	if d.credential != nil {
		if err := os.Chown(b.profile, int(d.credential.Uid), int(d.credential.Gid)); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	b.port = fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.requests.add(r.URL.String())
		w.WriteHeader(http.StatusNoContent)
	}))
	return b
}

// start opens a page. The command starts a browser, and gets further arguments for it.
func (b *browserTest) start(cmd *exec.Cmd, page string) {
	b.t.Helper()
	b.requests.clear()
	cmd.Args = append(cmd.Args, "--headless", "--no-remote", "--profile", b.profile, page)
	b.browser = startProcess(b.t, cmd, nil)
	b.browser.patience = desktopTime
}

// waitFor waits until the browser has sent a request.
func (b *browserTest) waitFor(request string) {
	b.t.Helper()
	b.browser.whileRunning(func() error {
		if requests := b.requests.list(); !slices.Contains(requests, request) {
			return fmt.Errorf("the browser has not requested %s, only %q", request, requests)
		}
		return nil
	})
}

func (b *browserTest) stop() {
	b.t.Helper()
	b.browser.signal(syscall.SIGTERM)
	b.browser.wait()
}
