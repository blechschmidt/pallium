package integration

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image/color"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/blechschmidt/pallium/test/docs"
	"github.com/blechschmidt/pallium/test/services"
)

// The following tests run the examples of the documentation that show windows, apart from the browsers.

// tracker tells the participants of a BitTorrent network about each other. It is a page of the web server.
type tracker struct {
	mu    sync.Mutex
	peers []netip.AddrPort
}

// announceURL is the address of the tracker.
const announceURL = "http://" + services.WebName + "/announce"

// ServeHTTP implements [http.Handler]. See https://www.bittorrent.org/beps/bep_0023.html for the format of the answer.
func (t *tracker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client, err := netip.ParseAddrPort(r.RemoteAddr)
	port, portErr := strconv.ParseUint(r.URL.Query().Get("port"), 10, 16)
	if err != nil || portErr != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if peer := netip.AddrPortFrom(client.Addr(), uint16(port)); !slices.Contains(t.peers, peer) {
		t.peers = append(t.peers, peer)
	}
	lists := make(map[bool][]byte) // by the IP version
	for _, peer := range t.peers {
		is6 := peer.Addr().Is6()
		lists[is6] = binary.BigEndian.AppendUint16(append(lists[is6], peer.Addr().AsSlice()...), peer.Port())
	}
	fmt.Fprintf(w, "d8:intervali10e12:min intervali5e5:peers%d:%s6:peers6%d:%se", len(lists[false]), lists[false], len(lists[true]), lists[true])
}

// addresses returns the addresses at which the tracker has seen a participant that uses the given port.
func (t *tracker) addresses(port uint16) []netip.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	var addresses []netip.Addr
	for _, peer := range t.peers {
		if peer.Port() == port {
			addresses = append(addresses, peer.Addr())
		}
	}
	return addresses
}

// turnOffProfile turns off the AppArmor profile of the BitTorrent client as the documentation says.
func turnOffProfile(t *testing.T) {
	t.Helper()
	const profile, link = "/etc/apparmor.d/transmission", "/etc/apparmor.d/disable/transmission"
	documentation := readFile(t, "../../doc/examples.md")
	t.Cleanup(func() { thisMachine.shell(t, "rm "+link+"; apparmor_parser --replace "+profile) })
	for _, command := range []string{"sudo ln -s " + profile + " /etc/apparmor.d/disable/", "sudo apparmor_parser -R " + profile} {
		if !strings.Contains(documentation, "\n"+command+"\n") {
			t.Errorf("the documentation has changed: %s", command)
		}
		thisMachine.shell(t, command)
	}
}

// TestBitTorrent runs the documented BitTorrent client behind a VPN. It gets a file from another participant.
func TestBitTorrent(t *testing.T) {
	turnOffProfile(t)
	root := newPalliumClient(t, services.OpenVPN)
	c, d := root.asTester(t), root.newDesktop(t)
	server, tracker := c.lab.OpenVPN, &tracker{}
	c.lab.Web.Handle("/announce", tracker.ServeHTTP)

	const (
		name           = "file.bin"
		port, peerPort = 51413, 51414
	)
	directory := c.ownDir(t)
	content := make([]byte, 5<<20)
	for i := range content {
		content[i] = byte(i >> 8)
	}
	runCommand(t, c.program("sh", "-ec", `cd "$0"; mkdir settings torrents downloads others; cat > others/`+name, directory), string(content)).expect(t, 0, "", "")
	path := func(elements ...string) string { return filepath.Join(append([]string{directory}, elements...)...) }
	d.run(t, "transmission-create", "--tracker", announceURL, "--outfile", path(name+".torrent"), path("others", name))

	// The other participant has the complete file.
	peer := c.lab.AddPeer(t)
	atPeer := c.lab.CaptureServer(t, services.Peer)
	cmd := peer.CommandAs(t.Context(), c.account, "transmission-cli", "--config-dir", path("others-settings"), "--download-dir", path("others"),
		"--port", fmt.Sprint(peerPort), "--no-portmap", path(name+".torrent"))
	seeder := startProcess(t, cmd, nil)
	seeder.patience = desktopTime
	seeder.waitForText("Seeding")

	// Everything is turned on with which the client looks for others, for example in the local network.
	settings, err := json.Marshal(map[string]any{
		"user-has-given-informed-consent": true, "show-options-window": false, "download-dir": path("downloads"), "peer-port": port,
		"watch-dir": path("torrents"), "watch-dir-enabled": true, "dht-enabled": true, "lpd-enabled": true, "pex-enabled": true, "utp-enabled": true,
		"port-forwarding-enabled": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	runCommand(t, c.program("sh", "-ec", `cat > "$0"`, path("settings", "settings.json")), string(settings)).expect(t, 0, "", "")
	t.Setenv("TRANSMISSION_HOME", path("settings"))
	profile, err := docs.Profile("../..", "doc/examples.md: Running a BitTorrent client behind a VPN", "/home/you/openvpn.ovpn", server.UDP.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	c.addProfile(t, "bittorrent", profile)
	capture, queries := c.lab.Capture(t), len(c.lab.DNS.Queries())
	f := c.startExample(t, "bittorrent")
	window := d.awaitWindow(f, "Transmission")
	d.run(t, "cp", path(name+".torrent"), path("torrents"))
	f.whileRunning(func() error {
		got, err := os.ReadFile(path("downloads", name))
		if err == nil && sha256.Sum256(got) != sha256.Sum256(content) {
			err = fmt.Errorf("the file is not complete: got %d bytes, want %d", len(got), len(content))
		}
		return err
	})
	d.quit(f, window)

	// Nobody has seen the address of the client.
	capture.CheckLeaks(t, server.IPv4)
	if clients := atPeer.Clients(t, peerPort); len(clients) == 0 || slices.ContainsFunc(clients, func(client netip.Addr) bool { return !server.Contains(client.String()) }) {
		t.Errorf("the other participant has got packets from %v, want the address of the VPN", clients)
	}
	if clients := tracker.addresses(port); len(clients) == 0 || slices.ContainsFunc(clients, func(client netip.Addr) bool { return !server.Contains(client.String()) }) {
		t.Errorf("the tracker knows the addresses %v, want that of the VPN", clients)
	}
	names := make(map[string]bool)
	for _, query := range c.lab.DNS.Queries()[queries:] {
		names[strings.ToLower(query.Name)] = true
		if !server.UDP.DNS.Contains(query.Server.String()) || c.lab.Client.Contains(query.Client.Addr().String()) {
			// The other participant is on the internet as well, and uses the public server.
			if peer.Contains(query.Client.Addr().String()) {
				continue
			}
			t.Errorf("unexpected query, want one to the server of the VPN: %v", query)
		}
	}
	t.Logf("The programs have looked up these names: %v", names)
	c.expectNoSession(t)
}

// TestZoom runs the real client in the documented sandbox. Without the servers of Zoom, there are no meetings, so other programs use the
// camera and the loudspeaker in the same session.
func TestZoom(t *testing.T) {
	const camera = "/dev/video9" // This device stands for one.
	thisMachine.shell(t, "mknod --mode=666 "+camera+" c 1 5")
	t.Cleanup(func() { thisMachine.shell(t, "rm "+camera) })
	root := newPalliumClient(t)
	c, d := root.asTester(t), root.newDesktop(t)
	profile, err := docs.Profile("../..", "doc/examples.md: Unprivileged Zoom sandbox")
	if err != nil {
		t.Fatal(err)
	}
	c.addProfile(t, "zoom", profile)
	home := c.removeVirtualUser(t, "zoom")
	f := c.startExample(t, "zoom")
	f.patience = 2 * desktopTime
	d.awaitWindow(f, "Zoom Workplace (pallium)")
	d.awaitColor(f, color.NRGBA{R: 0x0b, G: 0x5c, B: 0xff}, 300) // This is the logo on the page for the login.

	const script = "whoami; ls /home /opt; echo /dev/video*; head -c 1000 " + camera + " | wc -c"
	c.pallium(t, "exec", "zoom", "sh", "-c", script).expect(t, 0, "zoom\n/home:\nzoom\n\n/opt:\nzoom\n"+camera+"\n1000\n", "")
	d.expectTone(t, toneDuration, func() {
		runCommand(t, c.command(append([]string{"exec", "zoom"}, playArgs()...)...), string(tone(toneDuration))).expect(t, 0, "", "")
	})
	c.pallium(t, "stop", "zoom").expect(t, 0, "", "")
	f.wait()
	c.expectNoSession(t)
	// The settings are available to the next session, but the user does not have them.
	if _, err := os.Stat(filepath.Join(home, ".zoom")); err != nil {
		t.Error(err)
	}
	expectMissing(t, filepath.Join(c.account.HomeDir, ".zoom"))
}
