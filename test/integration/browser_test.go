package integration

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image/color"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/test/docs"
	"github.com/blechschmidt/pallium/test/services"
)

// The following tests run the browsers of the examples in the documentation. They open a page on the web server of the lab.

const (
	pageTitle = "Example page"
	pageURL   = "http://" + services.WebName + "/page"
	// pageContent is a page with the color pageColor. It plays a tone as soon as the test permits it, and then starts a download. If it
	// has a problem, it opens another page, because the browser possibly does not permit it to send anything itself.
	pageContent = `<!DOCTYPE html>
<title>` + pageTitle + `</title>
<body style="background: #20a040">
<audio id="tone" src="/tone.wav" preload="auto"></audio>
<script>
const tone = document.getElementById("tone")
const report = reason => location = "/problem?" + encodeURIComponent(reason)
tone.onerror = () => report(tone.error.message)
tone.onended = () => location = "/file"
document.cookie = "visited=yes; max-age=1000000"
fetch("/permission").then(response => response.ok && tone.play()).catch(report)
</script>
`
	// Chromium accepts text without any question, even if somebody could have changed it on the way.
	downloadName    = "downloaded.txt"
	downloadContent = "This is the content of the file.\n"
)

var pageColor = color.NRGBA{R: 0x20, G: 0xa0, B: 0x40}

// website is the page for the browsers, with everything that belongs to it.
type website struct {
	server *services.WebServer
	// cookies contains the cookie of each request for the page.
	cookies arrivals
	// before is the number of requests before the current visit.
	before int

	mu sync.Mutex
	// permission is closed as soon as the page may play the tone during the current visit, and over at the end of the visit.
	permission, over chan struct{}
}

// addWebsite adds the page to the web server of the lab.
func (c palliumClient) addWebsite() *website {
	w := &website{server: c.lab.Web}
	w.server.Handle("/page", func(response http.ResponseWriter, r *http.Request) {
		w.cookies.add(r.Header.Get("Cookie"))
		response.Header().Set("Content-Type", "text/html")
		fmt.Fprint(response, pageContent)
	})
	w.server.Handle("/tone.wav", func(response http.ResponseWriter, r *http.Request) {
		http.ServeContent(response, r, "tone.wav", time.Time{}, bytes.NewReader(waveFile(toneDuration)))
	})
	w.server.Handle("/permission", func(response http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		permission, over := w.permission, w.over
		w.mu.Unlock()
		select {
		case <-permission:
		case <-over:
			response.WriteHeader(http.StatusForbidden)
		case <-r.Context().Done():
		}
	})
	w.server.Handle("/problem", func(http.ResponseWriter, *http.Request) {})
	w.server.Handle("/file", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/octet-stream")
		response.Header().Set("Content-Disposition", "attachment; filename="+downloadName)
		fmt.Fprint(response, downloadContent)
	})
	return w
}

// waveFile returns a file in the format WAV that contains the tone.
func waveFile(duration time.Duration) []byte {
	const sampleSize = 2
	samples := tone(duration)
	var file bytes.Buffer
	for _, field := range []any{
		[]byte("RIFF"), uint32(36 + len(samples)), []byte("WAVEfmt "), uint32(16), uint16(1), uint16(1), uint32(sampleRate),
		uint32(sampleRate * sampleSize), uint16(sampleSize), uint16(8 * sampleSize), []byte("data"), uint32(len(samples)), samples,
	} {
		binary.Write(&file, binary.LittleEndian, field)
	}
	return file.Bytes()
}

// await waits until the browser has requested a path since the beginning of the visit.
func (w *website) await(f *frontEnd, path string) {
	f.t.Helper()
	f.whileRunning(func() error {
		var requests []string
		for _, request := range w.server.Requests()[w.before:] {
			if _, problem, found := strings.Cut(request.URL, "/problem?"); found {
				problem, _ = url.QueryUnescape(problem)
				f.t.Fatalf("the page has a problem: %s", problem)
			}
			if strings.HasSuffix(request.URL, path) {
				return nil
			}
			requests = append(requests, request.URL)
		}
		return fmt.Errorf("the browser has not requested %s, but %q", path, requests)
	})
}

// expectPage checks what the user of a browser sees. The result is the ID of the window with the given title.
func (w *website) expectPage(f *frontEnd, d *desktop, title string) (window string) {
	f.t.Helper()
	w.await(f, "/page")
	window = d.awaitWindow(f, title)
	d.awaitColor(f, pageColor, 300000)
	w.await(f, "/permission")
	return window
}

// expectTone checks what the user of a browser hears, until the browser has requested the file.
func (w *website) expectTone(f *frontEnd, d *desktop) {
	f.t.Helper()
	d.expectTone(f.t, toneDuration, func() { close(w.permission) })
	w.await(f, "/file")
}

// expectClient checks that the server has seen the browser only at the given addresses since the beginning of the visit.
func (w *website) expectClient(t *testing.T, addresses ...netip.Addr) {
	t.Helper()
	for _, request := range w.server.Requests()[w.before:] {
		if !slices.Contains(addresses, request.Client.Addr()) {
			t.Errorf("a request does not come from %v: %v", addresses, request)
		}
	}
}

// startVisit has to be called before a browser starts. It ends the previous visit, whose browser possibly still runs. Its page then
// gets the answer that it must not play the tone. Without an answer, it could report a problem during the new visit, because Firefox
// gives up a request that waits for five seconds after a change of the network, such as the end of the check for duplicate addresses.
func (w *website) startVisit() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.over != nil {
		close(w.over)
	}
	w.permission, w.over = make(chan struct{}), make(chan struct{})
	w.before = len(w.server.Requests())
	w.cookies.clear()
}

// configure creates a file in the directory /etc of the client, which ends together with the lab.
func (c palliumClient) configure(t *testing.T, path, content string) {
	t.Helper()
	cmd := c.lab.Client.Command(context.Background(), "sh", "-ec", `mkdir -p "$(dirname "$0")"; cat > "$0"`, path)
	runCommand(t, cmd, content).expect(t, 0, "", "")
}

// configureChromium makes Chromium open a page at the start, without any question and without requests to other servers.
func (c palliumClient) configureChromium(t *testing.T, page string) {
	t.Helper()
	address, err := url.Parse(page)
	if err != nil {
		t.Fatal(err)
	}
	address.Path = ""
	policy := map[string]any{
		"RestoreOnStartup": 4, "RestoreOnStartupURLs": []string{page}, "AutoplayAllowed": true, "PromptForDownloadLocation": false,
		"DownloadRestrictions": 0, "InsecureContentAllowedForUrls": []string{address.String()}, "SafeBrowsingProtectionLevel": 0,
		"NetworkPredictionOptions": 2, "BrowserSignin": 0,
	}
	for _, option := range []string{
		"BackgroundModeEnabled", "ComponentUpdatesEnabled", "DefaultBrowserSettingEnabled", "HardwareAccelerationModeEnabled",
		"HttpsUpgradesEnabled", "MetricsReportingEnabled", "PasswordManagerEnabled", "SearchSuggestEnabled", "TranslateEnabled",
	} {
		policy[option] = false
	}
	content, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	c.configure(t, "/etc/chromium/policies/managed/test.json", string(content))
	// Without the first option, the browser would show another page first. Without the second one, its processes would give up before
	// they are connected with each other, on gVisor in an emulated machine.
	//
	// Of the two addresses of the website, Chromium counts only that with IPv6 as part of the local network, because it is reserved for
	// documentation. If the page came with IPv4, for example because the connection with IPv6 took too long, it could not send any
	// further request with IPv6. The last option says that the address is a public one.
	c.configure(t, "/etc/chromium.d/test", fmt.Sprintf("CHROMIUM_FLAGS=\"$CHROMIUM_FLAGS --no-first-run --ipc-connection-timeout=600 "+
		"--ip-address-space-overrides=[%s]:80=public\"\n", c.lab.Web.IPv6))
}

// startExample starts the profile with the given name like a user, who also ends its program.
func (c palliumClient) startExample(t *testing.T, name string) *frontEnd {
	t.Helper()
	f := startProcess(t, c.command("run", name), nil)
	f.patience = desktopTime
	t.Cleanup(f.end)
	return f
}

// removeVirtualUser removes a virtual user at the end of the test, and returns the home directory.
func (c palliumClient) removeVirtualUser(t *testing.T, name string) (home string) {
	t.Helper()
	directory := filepath.Join(c.configDir(), "virtuser", name)
	t.Cleanup(func() { runCommand(t, c.program("rm", "-r", directory), "").expect(t, 0, "", "") })
	return filepath.Join(directory, "home")
}

// TestHardenedBrowser runs the documented browser on gVisor.
func TestHardenedBrowser(t *testing.T) {
	root := newPalliumClient(t)
	root.configureChromium(t, pageURL)
	c, d, w := root.asTester(t), root.newDesktop(t), root.addWebsite()
	const title = pageTitle + " - Chromium (pallium)"

	start := func(t *testing.T, profile string) *frontEnd {
		t.Helper()
		w.startVisit()
		f := c.startExample(t, profile)
		f.patience = 2 * desktopTime // Everything takes even longer on gVisor.
		return f
	}
	expectCookies := func(t *testing.T, want ...string) {
		t.Helper()
		if got := w.cookies.list(); !slices.Equal(got, want) {
			t.Errorf("the browser has sent the cookies %q, want %q", got, want)
		}
	}
	run := func(name, profile string, test func(t *testing.T, downloads string)) {
		t.Run(name, func(t *testing.T) {
			downloads := filepath.Join(c.ownDir(t), "Downloads")
			runCommand(t, c.program("mkdir", downloads), "").expect(t, 0, "", "")
			profile, err := docs.Replace(profile, "/home/you/Downloads", downloads)
			if err != nil {
				t.Fatal(err)
			}
			c.addProfile(t, name, profile)
			test(t, downloads)
			w.expectClient(t, c.lab.Client.All()...)
			c.expectNoSession(t)
		})
	}
	documented, err := docs.Profile("../..", "doc/examples.md: Hardened browser")
	if err != nil {
		t.Fatal(err)
	}
	if other, err := docs.Profile("../..", "README.md: Hardened browser"); err != nil || other != documented {
		t.Errorf("the README contains another profile (%v):\n%s", err, other)
	}

	run("persistent", documented, func(t *testing.T, downloads string) {
		c.removeVirtualUser(t, "browser")
		f := start(t, "persistent")
		window := w.expectPage(f, d, title)
		w.expectTone(f, d)
		expectCookies(t, "")
		f.whileRunning(func() error { return expectDownload(downloads) })
		c.pallium(t, "exec", "persistent", "sh", "-c", "whoami; dmesg | grep -c 'Starting gVisor'").expect(t, 0, "browser\n1\n", "")
		d.quit(f, window)
		// The next session has the same data.
		f = start(t, "persistent")
		w.await(f, "/permission")
		expectCookies(t, "visited=yes")
		f.end()
	})

	// This virtual user has another home directory, so the path of the shared folder changes as well.
	temporary, err := docs.Replace(documented, `"virtuser": "browser"`, `"virtuser": "$tmp"`, "/home/browser/", "/home/tmp/")
	if err != nil {
		t.Fatal(err)
	}
	run("temporary", temporary, func(t *testing.T, downloads string) {
		f := start(t, "temporary")
		w.expectPage(f, d, title)
		w.expectTone(f, d)
		expectCookies(t, "")
		f.whileRunning(func() error { return expectDownload(downloads) })
		f.end()
		if entries, err := os.ReadDir(filepath.Join(c.configDir(), "virtuser")); err == nil && len(entries) > 0 {
			t.Errorf("these virtual users exist: %v", entries)
		}
	})
}

// configureFirefox makes Firefox open a page at the start, without any question.
func (c palliumClient) configureFirefox(t *testing.T, page string) {
	t.Helper()
	type object = map[string]any
	content, err := json.Marshal(object{"policies": object{
		"Homepage": object{"URL": page, "StartPage": "homepage"}, "OverrideFirstRunPage": "", "OverridePostUpdatePage": "",
		"UserMessaging": object{"SkipOnboarding": true}, "SkipTermsOfUse": true, "DontCheckDefaultBrowser": true, "NoDefaultBookmarks": true,
		"DisableTelemetry": true, "DisableFirefoxStudies": true, "DisableAppUpdate": true, "PromptForDownloadLocation": false,
		"Permissions": object{"Autoplay": object{"Default": "allow-audio-video"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	c.configure(t, "/etc/firefox/policies/policies.json", string(content))
}

// TestNetworkChaining runs Firefox with the documented chain of a SOCKS proxy, Tor and OpenVPN.
func TestNetworkChaining(t *testing.T) {
	root := newPalliumClient(t, services.SOCKS, services.Tor, services.OpenVPN)
	root.configureFirefox(t, pageURL)
	c, d, w := root.asTester(t), root.newDesktop(t), root.addWebsite()
	lab, server := c.lab, c.lab.OpenVPN
	profile, err := docs.Profile("../..", "README.md: Network Chaining",
		"10.8.0.3:1080", netip.AddrPortFrom(lab.SOCKS.IPv4, lab.SOCKS.Port).String(), "jane.doe", lab.SOCKS.Username, "pass1234", lab.SOCKS.Password,
		"/path/to/conf.ovpn", server.TCP.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	c.addProfile(t, "chain", profile)
	home := c.removeVirtualUser(t, "janedoe")

	// Each server gets to know the one before it. The first one sees the user, and the website sees the last one.
	capture, queries := lab.Capture(t), len(lab.DNS.Queries())
	servers := []struct {
		service services.Service
		port    uint16
		client  netip.Addr
		capture *services.Capture
	}{
		{services.SOCKS, lab.SOCKS.Port, lab.Client.IPv4, nil}, {services.Tor, torPort, lab.SOCKS.IPv4, nil}, {services.OpenVPN, 1194, lab.Tor.Exit.IPv4, nil},
	}
	for i := range servers {
		servers[i].capture = lab.CaptureServer(t, servers[i].service)
	}
	w.startVisit()
	f := c.startExample(t, "chain")
	window := w.expectPage(f, d, pageTitle+" — Mozilla Firefox (pallium)")
	w.expectTone(f, d)
	f.whileRunning(func() error { return expectDownload(filepath.Join(home, "Downloads")) })
	c.pallium(t, "exec", "chain", "whoami").expect(t, 0, "janedoe\n", "")
	d.quit(f, window)

	w.expectClient(t, server.All()...)
	capture.CheckLeaks(t, lab.SOCKS.IPv4)
	for _, server := range servers {
		if clients := server.capture.Clients(t, server.port); !slices.Equal(clients, []netip.Addr{server.client}) {
			t.Errorf("the server for %s has got packets from %v, want %v", server.service, clients, server.client)
		}
	}
	// The same applies to the names of the websites. The names of the servers are not in the profile.
	for _, query := range lab.DNS.Queries()[queries:] {
		if !server.TCP.DNS.Contains(query.Server.String()) || lab.Client.Contains(query.Client.Addr().String()) {
			t.Errorf("unexpected query, want one to the server of the VPN: %v", query)
		}
	}
	c.expectNoSession(t)
}

// TestSeparateBrowser checks what the documentation says about a browser that already runs outside of the session.
func TestSeparateBrowser(t *testing.T) {
	root := newPalliumClient(t, services.SOCKS)
	root.configureFirefox(t, pageURL)
	c, d, w := root.asTester(t), root.newDesktop(t), root.addWebsite()
	proxy := c.lab.SOCKS
	chain := chainOf(socksHop(c.lab, proxy.IPv4).with("dns", []string{public4}))

	// All browsers have the same home directory, unless pallium provides another one.
	t.Cleanup(func() {
		runCommand(t, c.program("sh", "-c", "cd; rm -rf .mozilla .cache/mozilla .config/mozilla"), "").expect(t, 0, "", "")
	})
	w.startVisit()
	outside := startProcess(t, c.program("firefox"), nil)
	outside.patience = desktopTime
	d.awaitWindow(outside, pageTitle+" — Mozilla Firefox")
	w.await(outside, "/permission")
	w.expectClient(t, c.lab.Client.All()...)

	// A browser of the same user only passes the address of the page on, so this page does not use the proxy.
	w.startVisit()
	network, err := json.Marshal(object{"network": chain})
	if err != nil {
		t.Fatal(err)
	}
	inside := startProcess(t, c.command("exec", "--one-shot", string(network), "firefox", "http://"+services.WebName+"/text"), nil)
	inside.patience = desktopTime
	if status := inside.wait(); status != 0 {
		t.Errorf("got the status %d", status)
	}
	w.await(outside, "/text")
	w.expectClient(t, c.lab.Client.All()...)

	// A virtual user has a browser of their own.
	profile, err := docs.Profile("../..", "README.md: GUI Commands and Audio", `"sandbox":`, `"network": `+chain.String()+`, "sandbox":`)
	if err != nil {
		t.Fatal(err)
	}
	c.addProfile(t, "separate", profile)
	c.removeVirtualUser(t, "browser")
	w.startVisit()
	f := c.startExample(t, "separate")
	window := w.expectPage(f, d, pageTitle+" — Mozilla Firefox (pallium)")
	w.expectTone(f, d)
	w.expectClient(t, proxy.All()...)
	d.quit(f, window)
	c.expectNoSession(t)
}

// TestPPPBrowser runs Chromium with a connection of its own to the provider.
func TestPPPBrowser(t *testing.T) {
	c := newPalliumClient(t, services.PPPoE)
	c.configureChromium(t, "http://"+services.WebIPv4Name+"/page")
	d, w := c.newDesktop(t), c.addWebsite()
	// This is what sudo does.
	t.Setenv("SUDO_UID", d.account.Uid)
	t.Setenv("SUDO_GID", d.account.Gid)
	t.Setenv("TMPDIR", d.directory) // for the browser profile
	profile, err := docs.Profile("../..", "doc/examples.md: Browser with another IP address",
		`"eth0"`, `"`+c.lab.PPPoE.Interface+`"`, `"you"`, `"`+d.account.Username+`"`)
	if err != nil {
		t.Fatal(err)
	}
	path := c.addProfile(t, "ppp", profile)
	capture := c.lab.Capture(t)
	w.startVisit()
	s := clientSession{c, path, c.startExample(t, "ppp")}
	window := w.expectPage(s.frontEnd, d, pageTitle+" - Chromium")
	w.expectClient(t, s.pppAddress(t))
	c.pallium(t, "exec", "ppp", "whoami").expect(t, 0, d.account.Username+"\n", "")
	d.quit(s.frontEnd, window)
	capture.CheckPPPoE(t)
	c.expectNoSession(t)
}

// expectDownload checks that the file of the website is the only one in a directory.
func expectDownload(directory string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	if len(entries) != 1 || entries[0].Name() != downloadName {
		return fmt.Errorf("the directory for downloads contains %v", entries)
	}
	content, err := os.ReadFile(filepath.Join(directory, downloadName))
	if err == nil && string(content) != downloadContent {
		err = errors.New("the browser has saved another file: " + string(content))
	}
	return err
}
