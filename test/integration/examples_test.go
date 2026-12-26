package integration

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/test/services"
)

// TestExamples checks the examples in doc/examples.md.
func TestExamples(t *testing.T) {
	c := newPalliumClient(t, services.OpenConnect)
	t.Run("wireshark", func(t *testing.T) { c.forEachUser(t, testWireshark) })
	t.Run("openconnect", func(t *testing.T) { c.forEachUser(t, testOpenConnect) })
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
