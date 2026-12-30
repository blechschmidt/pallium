package integration

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/terminal"
	"github.com/blechschmidt/pallium/test/docs"
	"github.com/blechschmidt/pallium/test/services"
)

// TestExamples checks examples that need neither the Tor network nor windows.
func TestExamples(t *testing.T) {
	c := newPalliumClient(t, services.OpenConnect)
	t.Run("virtual_user", func(t *testing.T) { c.forEachUser(t, testVirtualUserExample) })
	t.Run("wireshark", func(t *testing.T) { c.forEachUser(t, testWireshark) })
	t.Run("openconnect", func(t *testing.T) { c.forEachUser(t, testOpenConnect) })
}

// testVirtualUserExample enters the documented commands in a terminal.
func testVirtualUserExample(t *testing.T, c palliumClient) {
	downloads := filepath.Join(c.ownDir(t), "Downloads")
	runCommand(t, c.program("sh", "-c", `mkdir "$0"; touch "$0/file1" "$0/file2"`, downloads), "").expect(t, 0, "", "")
	profile, err := docs.Profile("../..", "doc/examples.md: Virtual users", "/home/you/Downloads", downloads)
	if err != nil {
		t.Fatal(err)
	}
	c.addProfile(t, "john", profile)
	home := filepath.Join(c.configDir(), "virtuser/johndoe/home")
	t.Cleanup(func() { runCommand(t, c.program("rm", "-r", filepath.Dir(home)), "").expect(t, 0, "", "") })

	open := func() (*terminalUser, *frontEnd) {
		t.Helper()
		u := newTerminalUser(t, terminal.Size{Rows: 24, Columns: 80})
		cmd := c.command("run", "john")
		cmd.Env = append(cmd.Environ(), "SHELL=/bin/bash", "TERM=dumb")
		return u, startProcess(t, cmd, u.use)
	}
	// The virtual user has the IDs of the user who runs pallium.
	id, prompt := 0, "johndoe@pallium:~# "
	if c.account != nil {
		id, prompt = int(lookupTester(t).Uid), "johndoe@pallium:~$ "
	}
	u, f := open()
	for _, step := range []struct{ command, output string }{
		{"id", fmt.Sprintf("uid=%[1]d(johndoe) gid=%[1]d(johndoe) groups=%[1]d(johndoe)", id)},
		{"pwd", "\r\n/home/johndoe\r\n"},
		{"ls /mnt", "\r\nfile1  file2\r\n"},
		{"touch /mnt/file3; echo mine > note; ls -d /home/*", "\r\n/home/johndoe\r\n"},
	} {
		u.expect(prompt)
		u.enter(step.command + "\r")
		u.expect(step.output)
	}
	u.expect(prompt)
	u.enter("exit\r")
	if status := f.wait(); status != 0 {
		t.Errorf("got the status %d", status)
	}

	// The files of the virtual user are still there, both for the user and in the next session.
	runCommand(t, c.program("sh", "-c", `ls "$0"; cat "$1/note"`, downloads, home), "").expect(t, 0, "file1\nfile2\nfile3\nmine\n", "")
	u, f = open()
	u.expect(prompt)
	u.enter("cat note\r")
	u.expect("\r\nmine\r\n")
	u.enter("exit\r")
	f.wait()
	c.expectNoSession(t)
}

// checkTor is the command with which the documentation finds out whether a program uses Tor.
const checkTor = "curl https://check.torproject.org/api/ip"

// TestTorExamples checks the examples that need the Tor network. TestVMBehindTor contains the one with a virtual machine.
func TestTorExamples(t *testing.T) {
	c := newPalliumClient(t, services.Tor, services.SOCKS)
	for name, test := range map[string]func(*testing.T, palliumClient){
		"demo": testDemo, "command_line": testTorCommands, "go_program": testTorProgram, "yaml": testYAMLExample,
	} {
		t.Run(name, func(t *testing.T) {
			c.forEachUser(t, func(t *testing.T, c palliumClient) {
				c.expectRestored(t)
				test(t, c)
				c.expectNoSession(t)
			})
		})
	}
}

// shellPrompt is the prompt of a shell from openShell. The shells in sessions have other ones.
const shellPrompt = "outside> "

// openShell opens a terminal in which the user works on the client, outside of any session. The caller has to wait for the prompt
// before each command, because pallium passes everything that the user enters earlier on to the session.
func (c palliumClient) openShell(t *testing.T, variables ...string) (*terminalUser, *frontEnd) {
	t.Helper()
	u := newTerminalUser(t, terminal.Size{Rows: 24, Columns: 80})
	cmd := c.program("bash", "--norc")
	cmd.Env = append(append(cmd.Environ(), "SHELL=/bin/bash", "TERM=dumb", "PS1="+shellPrompt), variables...)
	return u, startProcess(t, cmd, u.use)
}

// leaveShell ends a shell from openShell.
func leaveShell(t *testing.T, u *terminalUser, shell *frontEnd) {
	t.Helper()
	u.expect(shellPrompt)
	u.enter("exit\r")
	if status := shell.wait(); status != 0 {
		t.Errorf("the shell has ended with the status %d", status)
	}
}

// testDemo does the same as the recording that the README describes.
func testDemo(t *testing.T, c palliumClient) {
	profile := c.addProfile(t, "demo", `{"network": {"chain": [{"type": "tor"}]}}`)
	left, leftShell := c.openShell(t)
	left.expect(shellPrompt)
	left.enter(checkTor + "\r")
	left.expect(`"IsTor":false`)
	left.expect(shellPrompt)
	left.enter("cat " + profile + "\r")
	left.expect(`{"type": "tor"}`)
	left.expect(shellPrompt)
	capture := c.lab.Capture(t) // The direct connection has ended.
	left.enter("pallium --loglevel DEBUG run demo\r")
	left.expect("Bootstrapped 100%")
	left.enter(checkTor + "\r")
	left.expect(`"IsTor":true`)

	// The second terminal uses the session of the first one, where the connections are logged.
	right, rightShell := c.openShell(t)
	right.expect(shellPrompt)
	right.enter("pallium shell demo\r" + checkTor + "\r")
	right.expect(`"IsTor":true`)
	right.enter("curl http://" + public4 + "\r")
	right.expect(c.lab.Tor.Exit.IPv4.String())
	left.expect(`a program has connected to a server address="` + public4 + `:80"`)
	right.enter("exit\r")
	leaveShell(t, right, rightShell)
	left.enter("exit\r")
	left.expect(shellPrompt)
	c.expectOnlyTor(t, capture)
	left.enter(checkTor + "\r")
	left.expect(`"IsTor":false`)
	leaveShell(t, left, leftShell)
}

// expectOnlyTor checks that the client has only exchanged packets with the Tor network.
func (c palliumClient) expectOnlyTor(t *testing.T, capture *services.Capture) {
	t.Helper()
	var entries []netip.Addr
	for _, entry := range c.lab.Tor.Entries {
		entries = append(entries, entry.IPv4)
	}
	capture.CheckLeaksToAny(t, entries...)
}

// testTorCommands uses the installed profile and the command lines with a profile in the README.
func testTorCommands(t *testing.T, c palliumClient) {
	readme, installed := readFile(t, "../../README.md"), readFile(t, "../../extra/profiles/tor.json")
	c.addProfile(t, "tor", installed)
	capture := c.lab.Capture(t)
	for command, isDocumented := range map[string]bool{
		"pallium exec --one-shot tor " + checkTor:                              false,
		`pallium exec '{"network": {"chain": [{"type": "tor"}]}}' ` + checkTor: true,
	} {
		if strings.Contains(readme, "\n"+command+"\n") != isDocumented {
			t.Errorf("the documentation has changed: %s", command)
		}
		got := runCommand(t, c.program("sh", "-c", command), "")
		if got.status != 0 || !strings.Contains(got.stdout, `"IsTor":true`) {
			t.Errorf("%s: got %+v", command, got)
		}
	}

	// The terminal remains the input of the shell.
	const command = "generate-profile | pallium shell -"
	if !strings.Contains(readme, "\n"+command+"\n") {
		t.Errorf("the documentation has changed: %s", command)
	}
	programs := c.ownDir(t)
	generator := filepath.Join(programs, "generate-profile")
	runCommand(t, c.program("sh", "-c", `cat > "$0"; chmod 755 "$0"`, generator), "#!/bin/sh\necho '"+installed+"'\n").expect(t, 0, "", "")
	u, shell := c.openShell(t, "PATH="+programs+":"+os.Getenv("PATH"))
	u.expect(shellPrompt)
	u.enter(command + "\r")
	u.expect("Bootstrapped 100%")
	u.enter("tty; " + checkTor + "\r")
	u.expect("/dev/pts/")
	u.expect(`"IsTor":true`)
	u.enter("exit\r")
	leaveShell(t, u, shell)
	c.expectOnlyTor(t, capture)
}

// testYAMLExample uses the profile with which the documentation explains the format YAML. The unit tests make sure that the one in JSON
// format next to it is the same. Only the address and the user of the proxy are those of the lab, and curl replaces the browser.
func testYAMLExample(t *testing.T, c palliumClient) {
	proxy := c.lab.SOCKS
	profiles, err := docs.Profiles("../..", "doc/overview.md: File formats")
	if err != nil {
		t.Fatal(err)
	}
	profile, err := docs.Replace(profiles[0], "192.0.2.1:1080", netip.AddrPortFrom(proxy.IPv4, proxy.Port).String(),
		"jane.doe", proxy.Username, "#1234", proxy.Password, "firefox", "curl -sS --max-time 60 http://"+public4)
	if err != nil {
		t.Fatal(err)
	}
	c.addProfile(t, "my_profile.yml", profile)
	capture, atProxy := c.lab.Capture(t), c.lab.CaptureServer(t, services.SOCKS)
	if got := c.pallium(t, "run", "my_profile"); got.status != 0 || got.stdout != proxy.IPv4.String() {
		t.Errorf("got %+v, want the address %s", got, proxy.IPv4)
	}
	c.expectOnlyTor(t, capture)
	if clients := atProxy.Clients(t, proxy.Port); !slices.Equal(clients, []netip.Addr{c.lab.Tor.Exit.IPv4}) {
		t.Errorf("the proxy has got packets from %v, want %v", clients, c.lab.Tor.Exit.IPv4)
	}
}

// testTorProgram runs the program in the directory examples, which uses the Go package.
func testTorProgram(t *testing.T, c palliumClient) {
	got := runCommand(t, c.program("example-tor", "-onion", "http://"+c.lab.Tor.Onion), "")
	lines := strings.Split(got.stdout, "\n")
	for i, want := range []string{
		"A Tor session is started. This may take a while ...", `"IsTor":true`, "Tor Project onion site status: 200", "Without Tor:", `"IsTor":false`, "",
	} {
		if i >= len(lines) || !strings.Contains(lines[i], want) || want == "" && lines[i] != "" {
			t.Fatalf("line %d does not contain %q: %+v", i, want, got)
		}
	}
	if got.status != 0 || !strings.Contains(got.stderr, "Bootstrapped 100%") {
		t.Errorf("got the status %d and these messages: %s", got.status, got.stderr)
	}
}

// testOpenConnect uses the profile in the comment of the script for openconnect. Only the server and the username are
// those of the service lab.
func testOpenConnect(t *testing.T, c palliumClient) {
	server := c.lab.OpenConnect
	path := documentedScript(t)
	_, rest, _ := strings.Cut(readFile(t, path), "could look as follows:\n#\n")
	comment, _, _ := strings.Cut(rest, "\n#\n# Items are passed")
	profile := regexp.MustCompile(`(?m)^# ?`).ReplaceAllString(comment, "")
	for documented, own := range map[string]string{"server.example.com": server.Name, "john.doe": server.Username} {
		if strings.Count(profile, documented) != 1 {
			t.Fatalf("the documentation does not contain %s:\n%s", documented, profile)
		}
		profile = strings.ReplaceAll(profile, documented, own)
	}

	c.shell(t, "mkdir -p /etc/pallium/scripts; cp "+path+" /etc/pallium/scripts; chmod 755 /etc/pallium/scripts/openconnect")
	defer c.shell(t, "rm -r /etc/pallium/scripts")

	// The user enters the password. The messages of openconnect are on standard error.
	cmd := c.command("exec", "--one-shot", c.writeOwn(t, "profile.json", profile),
		"curl", "-sS", "--max-time", "60", "http://"+public4, "http://["+public6+"]")
	got := runCommand(t, cmd, server.Password+"\n")
	if want := server.IPv4.String() + server.IPv6.String(); got.status != 0 || got.stdout != want {
		t.Errorf("got %+v, want the output %q", got, want)
	}
	if !strings.Contains(got.stderr, "Password:") {
		t.Errorf("the user has not seen the question for the password: %q", got.stderr)
	}
}

// testWireshark records the packets of a program. A script stands for Wireshark and copies them.
func testWireshark(t *testing.T, c palliumClient) {
	script, err := filepath.Abs("../../extra/scripts/wireshark")
	if err != nil {
		t.Fatal(err)
	}
	directory := c.ownDir(t)
	viewer, copied := filepath.Join(directory, "wireshark"), filepath.Join(directory, "copy.pcap")
	writeFile(t, viewer, "#!/bin/sh\necho 'Opening capture ...'\ncp \"$1\" "+copied+"; rm \"$1\"\n")
	if err := os.Chmod(viewer, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(cmd *exec.Cmd, input string) outcome {
		t.Helper()
		cmd.Env = append(cmd.Environ(), "PATH="+directory+":"+os.Getenv("PATH"))
		return runCommand(t, cmd, input)
	}

	fetch := fmt.Sprintf("curl -sS --max-time 20 http://%s http://[%s]", public4, public6)
	run(c.command("exec", "--root", "-", script, "sh", "-c", fetch), "{}").expect(t, 0, fmt.Sprintf(
		"Starting capture ...\nRunning command ...\n%s%sFinalizing capture ...\nOpening capture ...\n",
		c.lab.Client.IPv4, c.lab.Client.IPv6), "")

	// The file contains the two complete connections and nothing else.
	packets, err := exec.Command("tcpdump", "-n", "-r", copied).Output()
	if err != nil {
		t.Fatal(err)
	}
	servers, connections := []string{public4, public6}, make([]string, 2)
	for line := range strings.Lines(string(packets)) {
		connection := slices.IndexFunc(servers, func(server string) bool { return strings.Contains(line, " "+server+".80") })
		if connection < 0 {
			t.Errorf("this packet does not belong to the program: %s", line)
			continue
		}
		connections[connection] += line
	}
	for i, server := range servers {
		for _, want := range []string{"Flags [S]", "GET / HTTP/1.1", "HTTP/1.1 200 OK", "Flags [F.]"} {
			if !strings.Contains(connections[i], want) {
				t.Errorf("a packet with %q is missing in the connection to %s:\n%s", want, server, connections[i])
			}
		}
	}

	got := run(c.lab.Client.Command(context.Background(), script, "echo", "started"), "")
	if got.status != 1 || got.stdout != "Starting capture ...\n" || !strings.Contains(got.stderr, "previous") {
		t.Errorf("got %+v although there is no session", got)
	}
}
