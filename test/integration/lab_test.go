package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/test/services"
)

// expectNoInternet checks that a test that works does not owe this to external servers.
func expectNoInternet(t *testing.T) {
	t.Helper()
	for _, address := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443", "8.8.8.8:53"} {
		if conn, err := net.DialTimeout("tcp", address, 5*time.Second); err == nil {
			conn.Close()
			t.Errorf("the virtual machine can access the internet: %s answers", address)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if addresses, err := net.DefaultResolver.LookupHost(ctx, "example.com"); err == nil {
		t.Errorf("the virtual machine can access the DNS: example.com has the addresses %v", addresses)
	}
}

// clientShell runs a shell script on the client of a lab and returns its output without the final line break.
func clientShell(t *testing.T, lab *services.Lab, script string) string {
	t.Helper()
	return commandOutput(t, lab.Client.Command(t.Context(), "sh", "-ec", script))
}

func commandOutput(t *testing.T, cmd *exec.Cmd) string {
	t.Helper()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%q has failed: %v\n%s%s", cmd.Args, err, out, &stderr)
	}
	if stderr.Len() > 0 {
		t.Logf("%q: %s", cmd.Args, &stderr)
	}
	return strings.TrimSuffix(string(out), "\n")
}

// The following tests start labs with a single service, so that none depends on another one. An ordinary client program
// uses the service.

func TestLabProxies(t *testing.T) {
	testLabServices(t, services.SOCKS, services.HTTPProxy, services.SSH)
}

func TestLabVPNs(t *testing.T) {
	testLabServices(t, services.OpenVPN, services.WireGuard, services.OpenConnect, services.PPPoE)
}

func TestLabTor(t *testing.T) {
	testLabServices(t, services.Tor)
}

func testLabServices(t *testing.T, names ...services.Service) {
	expectNoInternet(t)
	for _, name := range names {
		t.Run(string(name), func(t *testing.T) {
			check := newLeakCheck(t, os.TempDir())
			t.Run("lab", func(t *testing.T) { // The lab stops at the end of this test.
				checkServices(t, services.Start(t, name), name)
			})
			check.nothingRemains()
		})
	}
}

func checkServices(t *testing.T, lab *services.Lab, names ...services.Service) {
	for _, name := range names {
		t.Run(string(name), func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			if err := lab.Check(t.Context(), name); err != nil {
				t.Fatal(err)
			}
			t.Logf("The service works. The check took %v", time.Since(start).Round(time.Millisecond))
		})
	}
}

// TestCompleteLab starts all services at the same time.
func TestCompleteLab(t *testing.T) {
	expectNoInternet(t)
	check := newLeakCheck(t, os.TempDir())
	t.Run("first start", func(t *testing.T) {
		checkServices(t, services.Start(t, services.All...), services.All...)
	})
	check.nothingRemains()
	// If the first lab had left something behind, for example an address or a port, this could fail.
	t.Run("second start", func(t *testing.T) {
		services.Start(t, services.All...)
	})
	check.nothingRemains()
}

// TestLabNetwork examines what all labs have in common. The SSH server is there because ssh has special demands when it
// runs without root privileges.
func TestLabNetwork(t *testing.T) {
	// The lab must not change these files, although its machines have others.
	systemState := func() string {
		t.Helper()
		return commandOutput(t, exec.Command("sh", "-c",
			"cat /etc/resolv.conf /etc/hosts /etc/shadow; hostname; cat /proc/sys/net/ipv4/ip_forward; nft list ruleset"))
	}
	before := systemState()
	check := newLeakCheck(t, os.TempDir())
	t.Run("lab", func(t *testing.T) {
		lab := services.Start(t, services.SSH)
		if err := check.before.remains(t, nil, processes, namespaces); err != nil {
			t.Errorf("the lab is visible on the system: %v", err)
		}
		t.Run("web server", func(t *testing.T) { testLabWebServer(t, lab) })
		t.Run("names", func(t *testing.T) { testLabNames(t, lab) })
		t.Run("isolation", func(t *testing.T) { testLabIsolation(t, lab) })
		t.Run("files", func(t *testing.T) { testLabFiles(t, lab) })
		t.Run("unprivileged user", func(t *testing.T) { testLabUser(t, lab) })
		t.Run("commands", func(t *testing.T) { testLabCommands(t, lab) })
		if after := systemState(); after != before {
			t.Errorf("the lab has changed the system:\n%s\nbefore:\n%s", after, before)
		}
	})
	check.nothingRemains()
}

func testLabWebServer(t *testing.T, lab *services.Lab) {
	client := lab.Client.Addresses
	for url, want := range map[string]string{
		"http://" + services.WebIPv4Name:  client.IPv4.String(),
		"http://" + services.WebIPv6Name:  client.IPv6.String(),
		"https://" + services.WebIPv4Name: client.IPv4.String(),
		"https://" + services.WebIPv6Name: client.IPv6.String(),
		// The public services that the lab replaces. The client trusts their certificates.
		"https://api.ipify.org":                client.IPv4.String(),
		"https://api6.ipify.org":               client.IPv6.String(),
		"https://ipv4.wtfismyip.com/text":      client.IPv4.String(),
		"https://1.1.1.1":                      client.IPv4.String(),
		"https://[2606:4700:4700::1111]":       client.IPv6.String(),
		"https://check.torproject.org/api/ip":  `"IsTor":false`,
		"http://ipv4.web.test/download/100000": strings.Repeat("\x00", 100_000),
	} {
		out := commandOutput(t, lab.Client.Command(t.Context(), "curl", "-sSfg", "--max-time", "20", url))
		if !strings.Contains(out, want) {
			t.Errorf("%s: got %.200q, want %.200q", url, out, want)
		}
	}
	requests := lab.Web.Requests()
	if !slices.ContainsFunc(requests, func(r services.Request) bool {
		return r.Client.Addr() == client.IPv4 && r.URL == "https://api.ipify.org/" && r.Method == "GET"
	}) {
		t.Errorf("the web server has not recorded a request: %v", requests)
	}
}

func testLabNames(t *testing.T, lab *services.Lab) {
	added := netip.MustParseAddr("192.0.2.123")
	lab.DNS.Add("added.test", added)
	provider, public := lab.DNS.Provider, lab.DNS.Public
	for _, test := range []struct{ command, want string }{
		{"dig +short resolver.test", provider.IPv4.String()},
		{"dig +short @" + provider.IPv6.String() + " resolver.test AAAA", provider.IPv6.String()},
		{"dig +short @" + public.IPv4.String() + " resolver.test", public.IPv4.String()},
		{"dig +short +tcp @" + public.IPv6.String() + " resolver.test AAAA", public.IPv6.String()},
		{"dig +short added.test", added.String()},
		{"dig +noall +comments missing.test | grep -o NXDOMAIN", "NXDOMAIN"},
		{"dig +noall +comments ipv4.web.test AAAA | grep -oE 'NOERROR|ANSWER: 0'", "NOERROR\nANSWER: 0"},
		{"getent ahostsv4 web.test | awk '{print $1; exit}'", lab.Web.IPv4.String()},
		{"getent ahostsv6 web.test | awk '{print $1; exit}'", lab.Web.IPv6.String()},
		// The answer does not fit into a UDP packet.
		{"dig +short " + services.LargeName + " TXT | tr -dc a-z | wc -c", fmt.Sprint(4000 - 4000/6)},
	} {
		if got := clientShell(t, lab, test.command); got != test.want {
			t.Errorf("%s: got %q, want %q", test.command, got, test.want)
		}
	}

	var protocols []string
	for _, query := range lab.DNS.Queries() {
		if query.Name == services.LargeName && query.Client.Addr() == lab.Client.IPv4 {
			protocols = append(protocols, query.Protocol)
		}
	}
	if !slices.Equal(protocols, []string{"udp", "tcp"}) {
		t.Errorf("the client has asked for the large record over %v", protocols)
	}
}

// testLabIsolation checks that the lab is a network of its own, although the virtual machine has a connection.
func testLabIsolation(t *testing.T, lab *services.Lab) {
	if err := connectToBeacon(); err != nil {
		t.Errorf("the network of the virtual machine does not work: %v", err)
	}
	err := lab.Client.Do(func() error {
		if err := connectToBeacon(); err == nil {
			return errors.New("the client reaches the network of the virtual machine")
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
	address := netip.AddrPortFrom(lab.Web.IPv4, 80).String()
	if conn, err := net.DialTimeout("tcp", address, 5*time.Second); err == nil {
		conn.Close()
		t.Error("the virtual machine reaches the web server of the lab")
	}
}

func testLabFiles(t *testing.T, lab *services.Lab) {
	const name = "/etc/pallium-lab-test"
	clientShell(t, lab, "echo changed > "+name)
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Errorf("the system sees the changes of the client in /etc (%v)", err)
	}
	if got := clientShell(t, lab, "cat "+name); got != "changed" {
		t.Errorf("the client does not see its own changes: %q", got)
	}
	if got := clientShell(t, lab, "hostname; ls /sys/class/net"); got != "client\neth0\nlo" {
		t.Errorf("got the host name and the network interfaces %q", got)
	}
	// pallium mounts overlays on /etc. The kernel supports only two of them on top of each other, so there must not be one
	// already.
	clientShell(t, lab, `unshare --mount sh -ec '
		mount -t tmpfs tmpfs /mnt
		for i in 1 2; do
			mkdir -p /mnt/$i/upper /mnt/$i/work
			mount -t overlay overlay -o lowerdir=/etc,upperdir=/mnt/$i/upper,workdir=/mnt/$i/work /etc
			echo $i >> /etc/overlay
		done
		[ $(cat /etc/overlay | tr -d "\n") = 12 ]'
		[ ! -e /etc/overlay ]`)
}

// testLabUser checks that an ordinary user can work on the client as after a login. Many tests run pallium this way.
func testLabUser(t *testing.T, lab *services.Lab) {
	account := testerAccount(t)
	asTester := func(args ...string) string {
		t.Helper()
		cmd := lab.Client.CommandAs(t.Context(), account, args[0], args[1:]...)
		cmd.Dir = account.HomeDir
		return commandOutput(t, cmd)
	}
	want := strings.Join([]string{account.Uid, account.Gid, "tester", account.HomeDir, account.HomeDir}, "\n")
	if got := asTester("sh", "-c", `id --user; id --groups; echo "$USER"; echo "$HOME"; pwd`); got != want {
		t.Errorf("got the user %q, want %q", got, want)
	}
	if got := asTester("sh", "-c", "grep -E '^(CapEff|NoNewPrivs)' /proc/self/status | tr -d '\\t'"); got !=
		"CapEff:0000000000000000\nNoNewPrivs:0" {
		t.Errorf("got the privileges %q", got)
	}
	if got := asTester("sudo", "--non-interactive", "id", "--user"); got != "0" {
		t.Errorf("sudo runs programs as user %q", got)
	}
	asTester("sh", "-ec", `file=$(mktemp -p "$XDG_RUNTIME_DIR"); rm "$file"`)
	asTester("busctl", "--user", "call", "org.freedesktop.DBus", "/", "org.freedesktop.DBus", "GetId")
	if got := asTester("curl", "-sSf", "https://"+services.WebIPv4Name); got != lab.Client.IPv4.String() {
		t.Errorf("the web server sees the address %q", got)
	}
	asTester("ping", "-c", "1", "-W", "20", services.WebIPv6Name)
	// pallium works without root privileges because of user namespaces.
	asTester("unshare", "--user", "--map-root-user", "--net", "--mount", "sh", "-ec", `
		ip link add test type dummy
		mount -t tmpfs tmpfs /mnt
		mkdir /mnt/upper /mnt/work
		mount -t overlay overlay -o lowerdir=/etc,upperdir=/mnt/upper,workdir=/mnt/work /etc
		echo nameserver 192.0.2.1 > /mnt/resolv.conf
		mount --bind /mnt/resolv.conf "$(realpath /etc/resolv.conf)"
		grep -q 192.0.2.1 /etc/resolv.conf`)
	// There, the files of root seem to belong to nobody. ssh rejects some of its configuration files in this case.
	destination := lab.SSH.Username + "@" + lab.SSH.IPv4.String()
	asTester("unshare", "--user", "--map-current-user", "ssh", "-o", "BatchMode=yes", destination, "true")
}

// testLabCommands checks that a command on a machine behaves like any other command.
func testLabCommands(t *testing.T, lab *services.Lab) {
	directory := t.TempDir()
	cmd := lab.Client.Command(t.Context(), "sh", "-c", `echo "$1"; pwd; cat; exit 7`, "sh", `a "b" $c`)
	cmd.Dir, cmd.Stdin = directory, strings.NewReader("input")
	out, err := cmd.Output()
	if want := "a \"b\" $c\n" + directory + "\ninput"; string(out) != want || cmd.ProcessState.ExitCode() != 7 {
		t.Errorf("got %q and the error %v, want %q and the exit status 7", out, err, want)
	}

	// Signals reach the program directly, and the machine has no other process in between.
	cmd = lab.Client.Command(t.Context(), "sleep", "1000")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() error {
		name, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", cmd.Process.Pid))
		if err == nil && string(name) != "sleep\n" {
			err = fmt.Errorf("the process is still %s", name)
		}
		return err
	})
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	if status := cmd.ProcessState.Sys().(syscall.WaitStatus); status.Signal() != syscall.SIGTERM {
		t.Errorf("the program has ended with %v", cmd.ProcessState)
	}
}

// failingTest is a test that can fail without any effect on the real one, for tests of test helpers.
type failingTest struct {
	testing.TB
	errors   []string
	cleanups []func()
}

func (f *failingTest) Errorf(format string, args ...any) {
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
}
func (f *failingTest) Failed() bool           { return len(f.errors) > 0 }
func (f *failingTest) Cleanup(cleanup func()) { f.cleanups = append(f.cleanups, cleanup) }

func (f *failingTest) end() {
	for _, cleanup := range slices.Backward(f.cleanups) {
		cleanup()
	}
}

// sendFrame sends an Ethernet frame with a type that is reserved for experiments.
const sendFrame = `python3 -c '
import socket
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
    s.bind(("eth0", 0))
    s.send(b"\xff" * 6 + b"\x02" * 6 + b"\x88\xb5" + b"content" * 10)'`

// TestLabCapture checks that a capture notices everything that bypasses pallium, and that a test does not fail without
// a reason.
func TestLabCapture(t *testing.T) {
	artifacts := t.TempDir()
	t.Setenv("PALLIUM_TEST_ARTIFACTS", artifacts)
	lab := services.Start(t, services.SOCKS, services.PPPoE)
	proxy := fmt.Sprintf("socks5h://%s:%s@%s:%d", lab.SOCKS.Username, lab.SOCKS.Password, lab.SOCKS.IPv4, lab.SOCKS.Port)
	useProxy := "curl -sSf --proxy " + proxy + " https://web.test > /dev/null; "

	for _, test := range []struct {
		name    string
		script  string
		allowed []netip.Addr
		want    []string // parts of the error, or nothing if there is no leak
	}{
		{"proxy only", useProxy, []netip.Addr{lab.SOCKS.IPv4}, nil},
		{"nothing", "true", nil, nil},
		{"no proxy", "curl -sSf https://1.1.1.1 > /dev/null", []netip.Addr{lab.SOCKS.IPv4},
			[]string{"tcp 203.0.113.10:", "> 1.1.1.1:443", "has not sent any packet to 198.51.100.10"}},
		{"DNS leak", useProxy + "dig web.test > /dev/null", []netip.Addr{lab.SOCKS.IPv4},
			[]string{"has sent 1 packets", "udp 203.0.113.10:", "> 203.0.113.1:53"}},
		{"IPv6 leak", useProxy + "curl -sSf 'http://[2606:4700:4700::1111]' > /dev/null", []netip.Addr{lab.SOCKS.IPv4},
			[]string{"tcp [2001:db8:203::10]:", "> [2606:4700:4700::1111]:80"}},
		{"ping", useProxy + "ping -c 1 1.1.1.1 > /dev/null", []netip.Addr{lab.SOCKS.IPv4},
			[]string{"has sent 1 packets", "icmp 203.0.113.10:0 > 1.1.1.1:0"}},
		{"unanswered packet", "timeout 1 nc -u 192.0.2.99 1000 < /etc/hostname || true", nil,
			[]string{"udp 203.0.113.10:", "> 192.0.2.99:1000"}},
		{"another protocol", sendFrame, nil, []string{"has sent 1 packets", "ethertype 0x88b5"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &failingTest{TB: t}
			capture := lab.Capture(fake)
			clientShell(t, lab, test.script)
			capture.CheckLeaks(fake, test.allowed...)
			fake.end()
			errors := strings.Join(fake.errors, "\n")
			if fake.Failed() != (test.want != nil) {
				t.Errorf("unexpected result: %q", errors)
			}
			for _, part := range test.want {
				if !strings.Contains(errors, part) {
					t.Errorf("the error does not contain %q: %s", part, errors)
				}
			}

			// The recording helps to understand a failure.
			recordings, err := filepath.Glob(filepath.Join(artifacts, "*", "*.pcap"))
			if err != nil || (len(recordings) == 1) != (test.want != nil) {
				t.Fatalf("got the recordings %v, error: %v", recordings, err)
			}
			for _, recording := range recordings {
				out, err := exec.Command("tcpdump", "-n", "-tt", "-r", recording).Output()
				lines := regexp.MustCompile(`(?m)^\d+\.\d+ `).FindAll(out, -1) // The others belong to a previous line.
				if want := len(capture.Packets(t)); err != nil || len(lines) != want {
					t.Errorf("the recording does not contain %d packets (%v):\n%s", want, err, out)
				}
				if err := os.Remove(recording); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	t.Run("PPPoE", func(t *testing.T) { testPPPoECapture(t, lab) })
}

// testPPPoECapture checks that a capture recognizes the packets in a PPPoE connection.
func testPPPoECapture(t *testing.T, lab *services.Lab) {
	fake := &failingTest{TB: t}
	capture := lab.Capture(fake)
	clientShell(t, lab, `
		pppd call provider nodetach > /dev/null & trap "kill $!; wait $! || true" EXIT
		for i in $(seq 200); do ip route get 1.1.1.1 | grep -q ppp0 && break; sleep 0.1; done
		curl -sSf http://1.1.1.1 > /dev/null`)
	capture.CheckLeaks(fake)
	fake.end()
	errors := strings.Join(fake.errors, "\n")
	if !strings.Contains(errors, "eth1 ppp tcp 100.64.0.") || !strings.Contains(errors, "> 1.1.1.1:80") {
		t.Errorf("the capture does not contain the request to the web server: %s", errors)
	}
	// The messages that manage the connection are no leaks.
	if strings.Contains(errors, "ethertype") {
		t.Errorf("the capture reports messages of the line: %s", errors)
	}
}

// TestLabFailure checks that the files that explain a failure exist, but only if a test has failed.
func TestLabFailure(t *testing.T) {
	artifacts := t.TempDir()
	t.Setenv("PALLIUM_TEST_ARTIFACTS", artifacts)
	check := newLeakCheck(t)
	fake := &failingTest{TB: t}
	lab := services.Start(fake, services.SOCKS)
	clientShell(t, lab, "dig web.test > /dev/null; curl -sSf http://web.test > /dev/null")
	password := lab.SOCKS.Password
	fake.Errorf("this test has failed")
	fake.end()
	check.nothingRemains()
	for name, want := range map[string]string{
		"dns.log":              "for web.test A\n",
		"web.log":              "GET http://web.test/\n",
		"socks.log":            "running",
		"network-client.txt":   "inet 203.0.113.10/24",
		"network-socks.txt":    ":1080",
		"network-target.txt":   "192.0.2.80",
		"network-internet.txt": "home",
	} {
		content, err := os.ReadFile(filepath.Join(artifacts, t.Name(), "lab", name))
		if err != nil {
			t.Error(err)
		} else if !strings.Contains(string(content), want) {
			t.Errorf("%s does not contain %q:\n%s", name, want, content)
		}
	}
	if out, err := exec.Command("grep", "-r", password, artifacts).CombinedOutput(); err == nil {
		t.Errorf("the files contain a password: %s", out)
	}

	if err := os.RemoveAll(filepath.Join(artifacts, t.Name())); err != nil {
		t.Fatal(err)
	}
	fake = &failingTest{TB: t}
	services.Start(fake)
	fake.end()
	if entries, err := os.ReadDir(artifacts); err != nil || len(entries) > 0 || fake.Failed() {
		t.Errorf("a successful test leaves the files %v behind, errors: %v, %v", entries, err, fake.errors)
	}
}

// TestLabCommand checks the program lab, which starts a lab for other programs.
func TestLabCommand(t *testing.T) {
	// A lab with this server instead of the real one never becomes ready. The second file only has a content after its start.
	programs := t.TempDir()
	server, started := filepath.Join(programs, "pppoe-server"), filepath.Join(programs, "started")
	writeFile(t, started, "")
	writeFile(t, server, "#!/bin/sh\necho yes > "+started+"\nexec sleep 1000\n")
	if err := os.Chmod(server, 0o755); err != nil {
		t.Fatal(err)
	}
	check := newLeakCheck(t, os.TempDir())
	t.Run("program", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), "lab", "-services", "socks,http-proxy", "-user", "tester",
			"sh", "-c", `id --user --name; curl -sSf https://ipv4.web.test; echo; cat "$PALLIUM_LAB"; exit 7`)
		cmd.Stderr = os.Stderr
		out, _ := cmd.Output()
		if status := cmd.ProcessState.ExitCode(); status != 7 {
			t.Errorf("got the exit status %d, want 7", status)
		}
		text, ok := strings.CutPrefix(string(out), "tester\n203.0.113.10\n")
		if !ok {
			t.Fatalf("unexpected output:\n%s", out)
		}
		var lab map[string]struct{ IPv4, Password string }
		var unexpected *json.UnmarshalTypeError
		if err := json.Unmarshal([]byte(text), &lab); err != nil && !errors.As(err, &unexpected) {
			t.Fatal(err)
		}
		if lab["socks"].IPv4 != "198.51.100.10" || lab["http_proxy"].Password == "" || len(lab["ssh"].IPv4) > 0 {
			t.Errorf("unexpected description:\n%s", text)
		}
	})
	t.Run("check", func(t *testing.T) {
		logs := t.TempDir()
		cmd := exec.CommandContext(t.Context(), "lab", "-services", "wireguard", "-check", "-logs", logs)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "wireguard works") {
			t.Errorf("got the error %v and the output:\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(logs, "network-wireguard.txt")); err != nil {
			t.Error(err)
		}
	})
	t.Run("invalid arguments", func(t *testing.T) {
		for _, args := range [][]string{
			{"-services", "gopher"}, {"-user", "nobody-with-this-name"}, {"-services", "socks", "/nonexistent/program"},
		} {
			cmd := exec.CommandContext(t.Context(), "lab", args...)
			out, err := cmd.CombinedOutput()
			if last := args[len(args)-1]; err == nil || !strings.Contains(string(out), last) {
				t.Errorf("%v: got the error %v and the output:\n%s", args, err, out)
			}
		}
	})
	check.nothingRemains()

	// The lab must not survive its program, however it ends.
	for _, test := range []struct {
		signal syscall.Signal
		// starting means that the lab is still starting when it gets the signal. Otherwise, the program already runs.
		starting bool
		except   []string
	}{
		{syscall.SIGTERM, false, nil},
		{syscall.SIGINT, true, nil}, // Later, only the program decides what to do.
		{syscall.SIGKILL, false, []string{files}},
	} {
		t.Run(test.signal.String(), func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "lab", "-services", "ssh,pppoe", "-user", "tester",
				"sh", "-c", "echo ready; exec sleep 1000")
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			if test.starting {
				cmd.Env = append(os.Environ(), "PATH="+programs+":"+os.Getenv("PATH"))
				cmd.Stderr = &stderr
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if test.starting {
				eventually(t, func() error {
					if content, err := os.ReadFile(started); err != nil || len(content) == 0 {
						return fmt.Errorf("the server has not started: %v", err)
					}
					return nil
				})
			} else if _, err := stdout.Read(make([]byte, len("ready"))); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Process.Signal(test.signal); err != nil {
				t.Fatal(err)
			}
			cmd.Wait()
			if cmd.ProcessState.Success() {
				t.Error("the program has ended successfully")
			}
			if text := stderr.String(); test.starting && !strings.Contains(text, "interrupt signal received") {
				t.Errorf("the signal has not ended the start of the lab:\n%s", text)
			}
			check.in(t).nothingRemainsSoon(test.except...)
		})
	}
}
