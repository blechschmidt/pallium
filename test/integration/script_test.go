package integration

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/terminal"
	"github.com/blechschmidt/pallium/test/services"
)

// setUpDummy is a script that sets up a network interface which leads nowhere.
const setUpDummy = `
	ip link add "$PALLIUM_SCRIPT_INTERFACE" type dummy
	ip address add 192.0.2.1/32 dev "$PALLIUM_SCRIPT_INTERFACE"
	ip link set "$PALLIUM_SCRIPT_INTERFACE" up
	ip route replace default dev "$PALLIUM_SCRIPT_INTERFACE"
`

// setUpWireGuard is a script that connects to a WireGuard server. Its argument is a configuration file. No program remains.
const setUpWireGuard = `
	device=$PALLIUM_SCRIPT_INTERFACE
	gateway=$(ip -4 route show default | cut -d ' ' -f 3)
	ip link add "$device" type wireguard
	grep -vE '^(Address|DNS|MTU) = ' "$1" | wg setconf "$device" /dev/stdin
	for address in $(sed -n 's/^Address = //p' "$1" | tr -d ,); do ip address add "$address" dev "$device"; done
	ip link set "$device" up
	ip route add "$PALLIUM_SCRIPT_SERVER" via "$gateway"
	ip -4 route replace default dev "$device"
	ip -6 route replace default dev "$device"
`

// scriptHop returns a hop that runs a shell script with arguments.
func scriptHop(script string, args ...string) object {
	return object{"type": "script", "quiet": true, "path": append([]string{"sh", "-ec", script, "sh"}, args...)}
}

// documentedScript returns the path of the script for openconnect in the repository.
func documentedScript(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs("../../extra/scripts/openconnect")
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// openConnectHop returns a hop with the documented script. It gets the password from another script instead of the user.
// Before, this script runs further commands.
func (c palliumClient) openConnectHop(t *testing.T, before string) object {
	t.Helper()
	server := c.lab.OpenConnect
	return scriptHop(before+`
		echo "$PALLIUM_SCRIPT_PASSWORD" | "$1"`, documentedScript(t)).with("destination", server.Name).with("address", server.IPv4.String()).with(
		"username", server.Username).with("password", server.Password)
}

func TestScriptHop(t *testing.T) {
	newPalliumClient(t, services.OpenConnect, services.WireGuard, services.SOCKS).forEachUser(t, testScriptHop)
}

func testScriptHop(t *testing.T, c palliumClient) {
	server := c.lab.OpenConnect
	// Nobody has to look up the name of the server. Without root privileges, the script can replace files in /etc, but it cannot
	// change those of root.
	hop := c.openConnectHop(t, `
		{ cat /etc/hosts; echo "$PALLIUM_SCRIPT_ADDRESS $PALLIUM_SCRIPT_DESTINATION"; } > /etc/hosts.new
		mv /etc/hosts.new /etc/hosts`)
	dummy := scriptHop(setUpDummy)

	t.Run("egress", func(t *testing.T) { c.testEgress(t, chainOf(hop), server.Addresses, server.IPv4, 5<<20) })
	t.Run("second_hop", func(t *testing.T) {
		socks := socksHop(c.lab, c.lab.SOCKS.IPv4)
		before := len(c.lab.DNS.Queries())
		c.testEgress(t, chainOf(socks.with("dns", []string{public4}), c.openConnectHop(t, "")), server.Addresses, c.lab.SOCKS.IPv4, 1<<20)
		// The provider of the client must not get to know the name of the second server.
		queries := c.lab.DNS.Queries()[before:]
		for _, query := range queries {
			if query.Name != server.Name || query.Server.String() != public4 || !c.lab.SOCKS.Contains(query.Client.Addr().String()) {
				t.Errorf("unexpected query: %v", query)
			}
		}
		if len(queries) == 0 {
			t.Error("the script has not looked up the name")
		}
		c.testExit(t, chainOf(hop, socks), c.lab.SOCKS.Addresses, server.IPv4)
	})
	t.Run("properties", func(t *testing.T) { c.testScriptProperties(t, dummy) })
	t.Run("interface", func(t *testing.T) {
		wireGuard := c.lab.WireGuard
		file := c.writeOwn(t, "wg.conf", readFile(t, wireGuard.ConfigFile))
		own := scriptHop(setUpWireGuard, file).with("server", wireGuard.IPv4.String()).with("interface", "vpn0")
		c.testEgress(t, chainOf(own), wireGuard.Addresses, wireGuard.IPv4, 5<<20)
		check := c.newSessionCheck(t)
		for _, killSwitch := range []bool{true, false} {
			c.pallium(t, "run", newProfile(t, chainOf(own.with("interface", "vpn1").with("path", []string{"true"})).with("kill_switch", killSwitch).String())).expect(
				t, 1, "", "Error: cannot set up hop 0 (script): the script has not set up the network interface vpn1. If it uses another one, set "+
					"the property \"interface\"\n")
		}
		check.nothingRemains()
	})
	t.Run("resolv_conf", func(t *testing.T) { c.testScriptResolvConf(t, hop, dummy) })
	t.Run("run_directory", func(t *testing.T) { c.testRunDirectory(t, dummy) })
	t.Run("input", func(t *testing.T) { c.testScriptInput(t, dummy) })
	t.Run("questions", func(t *testing.T) { c.testScriptQuestions(t) })
	t.Run("messages", func(t *testing.T) {
		talkative := scriptHop(setUpDummy + `echo "This is the script."; (until ping -c 1 -W 1 192.0.2.1 > /dev/null; do :; done; sleep 1; echo "Later") &`)
		s := c.start(t, chainOf(talkative.with("quiet", false)).String())
		time.Sleep(2 * time.Second)
		s.end()
		if text := s.text(); text != "This is the script.\nready\n" {
			t.Errorf("got the messages %q", text)
		}
		s = c.start(t, chainOf(talkative).String())
		s.end()
		if text := s.text(); text != "ready\n" {
			t.Errorf("got the messages %q although the user does not want any", text)
		}
	})
	t.Run("background", func(t *testing.T) {
		// The interface gets its settings one after another when the script has already ended.
		slow := strings.ReplaceAll(strings.TrimSpace(setUpDummy), "\n", "; sleep 0.1; ")
		s := c.start(t, chainOf(scriptHop("(sleep 1; "+slow+") &")).String())
		if got := s.exec(t, 1, "ip route show default"); !strings.HasPrefix(got, "default via") {
			t.Errorf("got the default route %q", got)
		}
		if got := s.exec(t, 0, "ip route show default"); !strings.HasPrefix(got, "default dev tun0") {
			t.Errorf("got the default route %q in the namespaces of the script", got)
		}
		// The client of a VPN could look up the name of its server again, although all routes lead into the tunnel.
		if got := s.exec(t, 0, "dig +short web.test"); got != c.lab.Web.IPv4.String() {
			t.Errorf("a program of the script has got the address %q", got)
		}
	})
	t.Run("errors", func(t *testing.T) {
		text := c.writeOwn(t, "text", "This is not a program.")
		check := c.newSessionCheck(t)
		for _, test := range []struct {
			hop  object
			want string
		}{
			{scriptHop("echo problem; echo details >&2; exit 3"), "sh has ended: exit status 3\nproblem\ndetails"},
			{scriptHop("kill -KILL $$"), "sh has ended: signal: killed"},
			{dummy.with("path", "/missing"), "cannot start /missing: stat /missing: no such file or directory"},
			{dummy.with("path", "no-such-program"), "cannot start no-such-program: search in PATH: no such file or directory"},
			{dummy.with("path", text), "cannot start " + text + ": exec " + text + ": permission denied"},
		} {
			got := c.pallium(t, "run", newProfile(t, chainOf(test.hop).String()))
			got.expect(t, 1, "", "Error: cannot set up hop 0 (script): "+test.want+"\n")
		}
		check.nothingRemains()
	})
	t.Run("removal", func(t *testing.T) { c.testInterfaceRemoval(t, hop) })
	t.Run("cleanup", func(t *testing.T) {
		check := c.newSessionCheck(t)
		s := c.start(t, chainOf(hop).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()
		check.nothingRemains()
	})
	t.Run("end", func(t *testing.T) { c.testEnd(t, hop) })
}

// testScriptProperties checks what a script gets from the profile and from the environment.
func (c palliumClient) testScriptProperties(t *testing.T, dummy object) {
	directory := c.ownDir(t)
	const record = `
		out=$1; shift
		{ pwd; for argument in "$@"; do echo "argument: $argument"; done; env | grep '^PALLIUM_SCRIPT_' | LC_ALL=C sort; id -u; } > "$out"
	` + setUpDummy
	profile := newProfile(t, chainOf(scriptHop(record, directory+"/output", "two words", "").with("interface", "own0").with("Name", "John Doe").with(
		"port", 443).with("ratio", 0.5).with("flag", true).with("dns", []string{public4})).String())
	cmd := c.command("exec", "--one-shot", profile, "grep", "nameserver", "/etc/resolv.conf")
	cmd.Dir = directory
	cmd.Env = append(cmd.Environ(), "PALLIUM_SCRIPT_NAME=Jane Doe", "PALLIUM_SCRIPT_TOKEN=not in the profile")
	runCommand(t, cmd, "").expect(t, 0, "nameserver "+public4+"\n", "")
	want := directory + "\nargument: two words\nargument: \nPALLIUM_SCRIPT_FLAG=true\nPALLIUM_SCRIPT_INTERFACE=own0\nPALLIUM_SCRIPT_NAME=John Doe\n" +
		"PALLIUM_SCRIPT_PORT=443\nPALLIUM_SCRIPT_RATIO=0.5\nPALLIUM_SCRIPT_TOKEN=not in the profile\n0\n"
	if got := readFile(t, directory+"/output"); got != want {
		t.Errorf("the script has got\n%s\nwant\n%s", got, want)
	}

	// The path of a script can be relative to the current directory. A string can contain spaces, because it is only a path.
	script := c.writeOwn(t, "a script", "#!/bin/sh -e\n"+setUpDummy)
	if err := os.Chmod(script, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd = c.command("exec", "--one-shot", newProfile(t, chainOf(dummy.with("path", "./a script")).String()), "echo", "started")
	cmd.Dir = filepath.Dir(script)
	runCommand(t, cmd, "").expect(t, 0, "started\n", "")
}

// testScriptResolvConf checks which DNS servers the next hop uses.
func (c palliumClient) testScriptResolvConf(t *testing.T, hop, dummy object) {
	server := c.lab.OpenConnect
	want := fmt.Sprintf("nameserver %s\nnameserver %s", server.DNS.IPv4, server.DNS.IPv6)
	// The program vpnc-script, which openconnect starts, changes the file.
	c.testLookups(t, chainOf(hop), server.Addresses, server.IPv4, func(query services.Query) bool {
		return query.Protocol == "udp" && server.DNS.Contains(query.Server.String())
	}, func(s clientSession) {
		if got := s.exec(t, -1, "grep -v '^#' /etc/resolv.conf"); got != want {
			t.Errorf("resolv.conf contains %q, want %q", got, want)
		}
	})
	contents := func(network object) string {
		t.Helper()
		got := c.pallium(t, "exec", "--one-shot", newProfile(t, network.String()), "cat", "/etc/resolv.conf")
		if got.status != 0 {
			t.Fatalf("got %+v", got)
		}
		return got.stdout
	}
	// All settings remain, but servers in the namespaces of the script cannot be reached.
	own := scriptHop(setUpDummy + `printf 'search example.org\nnameserver 127.0.0.1\nnameserver 9.9.9.9\noptions timeout:3\n' > /etc/resolv.conf`)
	const settings = "search example.org\noptions timeout:3\n"
	for name, test := range map[string]struct {
		network object
		want    string
	}{
		"own file":       {chainOf(own), settings + "nameserver 9.9.9.9\n"},
		"before a dummy": {chainOf(own, object{"type": "dummy"}), settings + "nameserver 9.9.9.9\n"},
		"dns":            {chainOf(own.with("dns", []string{"1.2.3.4"})), "nameserver 1.2.3.4\n"},
		// The script does not change anything, so the servers of the previous hop are used through the tunnel.
		"no change": {chainOf(object{"type": "dummy", "dns": []string{"9.9.9.10"}}, dummy), "nameserver 9.9.9.10\n"},
	} {
		if got := contents(test.network); got != test.want {
			t.Errorf("%s: got the file %q, want %q", name, got, test.want)
		}
	}

	// The program of a VPN remains in the background, and can connect again. Hops with other servers keep them, whether these come from
	// another script or from the profile.
	directory := c.ownDir(t)
	s := c.start(t, chainOf(scriptHop(setUpDummy+`
		await() { until [ -e "$1" ]; do sleep 0.1; done; }
		echo nameserver 9.9.9.1 > /etc/resolv.conf
		{
			await "$1/first"; printf 'search example.org\nnameserver 9.9.9.2\n' > /etc/resolv.conf
			await "$1/second"; echo nameserver 9.9.9.3 > /etc/resolv.new; mv /etc/resolv.new /etc/resolv.conf
			await "$1/third"; : > /etc/resolv.conf; echo > /etc/other; echo > "$1/end"; exec sleep 1000
		} > /dev/null 2>&1 &`, directory), object{"type": "dummy"}, object{"type": "dummy"},
		scriptHop(setUpDummy+"echo nameserver 9.9.9.10 > /etc/resolv.conf"), object{"type": "dummy", "dns": []string{"1.2.3.4"}}).String())
	expect := func(want string) {
		t.Helper()
		eventually(t, func() error {
			for namespace, want := range map[int]string{
				1: want, 2: want, 3: "nameserver 9.9.9.10", 4: "nameserver 9.9.9.10", 5: "nameserver 1.2.3.4",
			} {
				if got := s.exec(t, namespace, "cat /etc/resolv.conf"); got != want {
					return fmt.Errorf("resolv.conf in the namespace %d contains %q, want %q", namespace, got, want)
				}
			}
			return nil
		})
	}
	expect("nameserver 9.9.9.1")
	c.shell(t, "touch "+directory+"/first")
	expect("search example.org\nnameserver 9.9.9.2")
	c.shell(t, "touch "+directory+"/second")
	expect("nameserver 9.9.9.3")
	c.shell(t, "touch "+directory+"/third; until [ -e "+directory+"/end ]; do sleep 0.1; done; sleep 0.5")
	expect("nameserver 9.9.9.3") // Without any server, the old ones remain.
}

// testRunDirectory checks that a script can use services of the host, but does not change its state.
func (c palliumClient) testRunDirectory(t *testing.T, dummy object) {
	c.shell(t, `
		mkdir -p /run/itest-service /run/vpnc; echo host | tee /run/itest.pid /run/vpnc/state > /run/itest-service/file
		chmod 755 /run/itest-service`)
	defer c.shell(t, "rm -r /run/itest-service /run/itest.pid; rm /run/vpnc/state; rmdir /run/vpnc")
	list := func() string { return c.shell(t, "ls -A /run /run/vpnc; cat /run/itest.pid /run/vpnc/state") }
	before := list()
	output := c.ownDir(t) + "/output"
	script := scriptHop(setUpDummy+`{
		cat /run/itest-service/file
		ls -d /run/vpnc /run/dbus /run/itest.pid 2> /dev/null || true
		echo script > /run/itest.pid
		mkdir /var/run/vpnc; echo script > /var/run/vpnc/state
		command -v resolvconf || true
		ls -d /run/systemd
	} > "$1"`, output)
	c.pallium(t, "exec", "--one-shot", newProfile(t, chainOf(script).String()), "true").expect(t, 0, "", "")
	if got := readFile(t, output); got != "host\n/run/systemd\n" {
		t.Errorf("the script has written %q", got)
	}
	if after := list(); after != before {
		t.Errorf("the directory of the host has changed from\n%s\nto\n%s", before, after)
	}
}

// testScriptInput checks what a script reads from standard input if this is not a terminal.
func (c palliumClient) testScriptInput(t *testing.T, dummy object) {
	output := c.ownDir(t) + "/output"
	reader := newProfile(t, chainOf(scriptHop(setUpDummy+`read -r line; echo "$line" > "$1"`, output)).String())
	runCommand(t, c.command("exec", "--one-shot", reader, "cat"), "for the script\nfor the program\n").expect(t, 0, "for the program\n", "")
	if got := readFile(t, output); got != "for the script\n" {
		t.Errorf("the script has read %q", got)
	}
	// Only scripts can read it.
	idle := newProfile(t, chainOf(dummy, object{"type": "dummy"}).String())
	runCommand(t, c.command("exec", "--one-shot", idle, "cat"), "everything\n").expect(t, 0, "everything\n", "")
	runCommand(t, c.command("exec", "--one-shot", reader, "cat"), "").expect(t, 1, "",
		"Error: cannot set up hop 0 (script): sh has ended: exit status 1\n")
}

// testScriptQuestions enters the password for openconnect in the terminal in which pallium runs.
func (c palliumClient) testScriptQuestions(t *testing.T) {
	server := c.lab.OpenConnect
	const command = `read -r line; echo "The program has got: $line"; read -r line`
	network := chainOf(object{
		"type": "script", "path": documentedScript(t), "destination": server.Name, "username": server.Username,
	})
	profile := filepath.Join(sharedDir(t), "profile.json")
	writeFile(t, profile, object{"network": network, "run": object{"command": command}}.String())
	// start starts a program in a terminal, which must have the same mode as before at the end of the test.
	start := func(t *testing.T, name string, args ...string) (*terminalUser, *frontEnd) {
		t.Helper()
		u := newTerminalUser(t, terminal.Size{Rows: 25, Columns: 200})
		mode := u.mode()
		p := startProcess(t, c.program(name, args...), u.use)
		t.Cleanup(func() {
			if now := u.mode(); now != mode {
				t.Errorf("the mode of the terminal was %+v, and is %+v now", mode, now)
			}
		})
		return u, p
	}
	expectQuestion := func(t *testing.T, u *terminalUser) {
		t.Helper()
		u.expect("Password:")
		eventually(t, func() error { // openconnect changes the mode after the question.
			if u.mode().Lflag&unix.ECHO != 0 {
				return fmt.Errorf("the terminal would show the password")
			}
			return nil
		})
	}

	t.Run("answer", func(t *testing.T) {
		check := c.newSessionCheck(t)
		u, p := start(t, "pallium", "run", profile)
		expectQuestion(t, u)
		u.enter(server.Password + "\r")
		u.expect("Continuing in background")
		u.enter("text\r") // openconnect is still running, but the terminal belongs to the program.
		u.expect("The program has got: text")
		c.pallium(t, "exec", profile, "curl", "-sS", "--max-time", "60", "http://"+public4).expect(t, 0, server.IPv4.String(), "")
		u.enter("\r")
		if status := p.wait(); status != 0 {
			t.Errorf("got the status %d", status)
		}
		if seen := u.seen.String(); strings.Contains(seen, server.Password) {
			t.Errorf("the terminal has shown the password: %q", seen)
		}
		check.nothingRemains()
	})
	t.Run("interrupt", func(t *testing.T) {
		check := c.newSessionCheck(t)
		u, p := start(t, "pallium", "run", profile)
		expectQuestion(t, u)
		u.enter("\x03")
		if status := p.wait(); status != 128+int(unix.SIGINT) {
			t.Errorf("got the status %d", status)
		}
		check.nothingRemains()
	})
	t.Run("changed mode", func(t *testing.T) {
		// In contrast to openconnect, this script does not restore the mode of the terminal.
		careless := newProfile(t, chainOf(scriptHop(`stty -echo; echo "Your secret:"; read -r line`).with("quiet", false)).String())
		u, p := start(t, "pallium", "run", careless)
		u.expect("Your secret:")
		u.enter("\x03")
		if status := p.wait(); status != 128+int(unix.SIGINT) {
			t.Errorf("got the status %d", status)
		}
	})
	t.Run("job control", func(t *testing.T) {
		check := c.newSessionCheck(t)
		u, shell := start(t, "bash", "--norc", "--noprofile", "-i")
		// The quotes keep the user from seeing the prompt already when they enter the command.
		u.enter("PS1='pro''mpt> '; set -b\r")
		u.expect("prompt> ")
		u.enter("pallium run " + profile + "\r")
		expectQuestion(t, u)
		u.enter("\x1a")
		u.expect("Stopped")
		u.expect("prompt> ")
		// While pallium is stopped, everything is for the shell.
		time.Sleep(time.Second)
		for i := range 5 {
			u.enter(fmt.Sprintf("echo line-$((%d + 1))\r", i))
			u.expect(fmt.Sprintf("line-%d", i+1))
			u.expect("prompt> ")
		}
		u.enter("fg\r")
		u.expect("pallium run")
		time.Sleep(time.Second)
		u.enter(server.Password + "\r")
		u.expect("Continuing in background")
		u.enter("text\r")
		u.expect("The program has got: text")
		u.enter("\r")
		u.expect("prompt> ")

		// A script in the background cannot ask anything. Otherwise, it would read what is for the shell.
		u.enter("pallium run " + profile + " & wait\r")
		u.expect("Error: cannot set up hop 0 (script): openconnect has ended: exit status 1")
		u.expect("prompt> ")
		u.enter("exit\r")
		if status := shell.wait(); status != 0 {
			t.Errorf("the shell has ended with the status %d", status)
		}
		check.nothingRemains()
	})
}

// testInterfaceRemoval ends openconnect during a session.
func (c palliumClient) testInterfaceRemoval(t *testing.T, hop object) {
	server := c.lab.OpenConnect
	end := func(t *testing.T, network object, signal unix.Signal, message string) clientSession {
		t.Helper()
		s := c.start(t, network.String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		kill(t, s.program(t, 0, "openconnect"), signal)
		s.waitForText("The hop does not work any more, so its traffic " + message + " hop=0 reason=\"the network interface tun0 does not exist any more")
		return s
	}
	network := chainOf(hop.with("dns", []string{public4}))
	t.Run("kill switch", func(t *testing.T) {
		capture := c.lab.Capture(t)
		s := end(t, network, unix.SIGKILL, "is blocked.")
		for _, address := range []string{public4 + ":80", "[" + public6 + "]:80", public4 + ":53", netip.AddrPortFrom(server.IPv4, server.Port).String()} {
			s.last(t).expectUnreachable(t, address)
		}
		s.end()
		capture.CheckLeaks(t, server.IPv4)
		if text := s.text(); strings.Count(text, "\n") != 2 {
			t.Errorf("got the messages %q, want one", text)
		}
	})
	t.Run("no kill switch", func(t *testing.T) {
		// In contrast to SIGKILL, this signal lets openconnect restore the previous route.
		s := end(t, network.with("kill_switch", false), unix.SIGTERM, "bypasses it.")
		s.last(t).expectSeenAs(t, public4, c.lab.Client.IPv4)
	})
	t.Run("new interface", func(t *testing.T) {
		// The client creates the interface anew, for example after an interruption. The hop continues to work.
		signal := c.ownDir(t) + "/signal"
		again := scriptHop(setUpDummy+"(until [ -e \"$1\" ]; do sleep 0.1; done; ip link delete tun0; sleep 1; "+
			strings.ReplaceAll(strings.TrimSpace(setUpDummy), "\n", ";")+") &", signal)
		s := c.start(t, chainOf(again.with("dns", []string{public4})).String())
		const readIndex = "ip -o link show tun0 2> /dev/null | cut -d : -f 1"
		index := s.exec(t, 0, readIndex)
		writeFile(t, signal, "")
		eventually(t, func() error {
			if now := s.exec(t, 0, readIndex); now == "" || now == index {
				return fmt.Errorf("there is no new interface: %q", now)
			}
			return nil
		})
		time.Sleep(6 * time.Second) // The hop waits so long for the new interface.
		s.end()
		if text := s.text(); text != "ready\n" {
			t.Errorf("got the messages %q", text)
		}
	})
}
