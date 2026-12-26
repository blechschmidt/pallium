package integration

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/blechschmidt/pallium/test/services"
)

// TestWithoutPrograms runs pallium in a root directory without any other program such as ip, nft, unshare or mount. Only
// the sessions need a shell. It is the one of BusyBox, which contains further programs, but pallium cannot find them.
func TestWithoutPrograms(t *testing.T) {
	c := newPalliumClient(t, services.WireGuard, services.SOCKS, services.HTTPProxy)
	c.emptyRoot = c.newEmptyRoot(t)
	c.forEachUser(t, testWithoutPrograms)
}

// newEmptyRoot creates a mount namespace with an almost empty root directory, and returns its path. It has the usual
// directories of the kernel, and those for changing files.
func (c palliumClient) newEmptyRoot(t *testing.T) string {
	t.Helper()
	const script = `
		mount -t tmpfs -o mode=755 tmpfs "$1"; cd "$1"
		mkdir -p dev etc old proc run sys tmp usr/bin; ln -s usr/bin bin; install -d -o tester -g tester home/tester
		for directory in dev proc run sys; do mount --rbind "/$directory" "$directory"; done; mount --bind /tmp tmp
		cp "$(command -v pallium)" bin/pallium; cp "$(command -v busybox)" bin/sh; cp /etc/resolv.conf etc
		pivot_root . old
		exec /bin/sh -ec 'umount -l old; rmdir old; echo ready; exec sleep 1100'`
	keeper := startProcess(t, c.lab.Client.Command(context.Background(), "unshare", "--mount", "sh", "-ec", script, "sh", t.TempDir()), nil)
	keeper.waitForText("ready\n")
	return fmt.Sprintf("/proc/%d/ns/mnt", keeper.cmd.Process.Pid)
}

// commandInEmptyRoot returns a command that runs pallium in the empty root directory.
func (c palliumClient) commandInEmptyRoot(args []string) *exec.Cmd {
	enter := []string{"--mount=" + c.emptyRoot}
	if c.account != nil {
		enter = append(enter, "--setuid="+c.account.Uid, "--setgid="+c.account.Gid)
	}
	cmd := c.lab.Client.Command(context.Background(), "nsenter", append(append(enter, "--", "/bin/pallium"), args...)...)
	cmd.Env = os.Environ()
	if c.account != nil {
		cmd.Env = c.lab.Client.CommandAs(context.Background(), c.account, "pallium").Env
	}
	cmd.Env = append(cmd.Env, "SHELL=/bin/sh") // The usual shell of the user is missing.
	return cmd
}

func testWithoutPrograms(t *testing.T, c palliumClient) {
	client := c.lab.Client.Addresses
	c.expectRestored(t)
	const fetch = "wget -T 20 -qO- http://"

	networks := []string{"{}"}
	if c.account == nil {
		networks = append(networks, `{"force_slirp": true}`)
	}
	for _, network := range networks {
		for name, want := range map[string]string{services.WebIPv4Name: client.IPv4.String(), services.WebIPv6Name: client.IPv6.String()} {
			c.pallium(t, "exec", "--one-shot", `{"network": `+network+`}`, "sh", "-c", fetch+name).expect(t, 0, want, "")
		}
	}

	hops := chainOf(c.wireGuardHop(t, readFile(t, c.lab.WireGuard.ConfigFile)), socksHop(c.lab, c.lab.SOCKS.IPv4),
		httpHop(c.lab, c.lab.HTTPProxy.IPv4).with("dns", []string{public4}))
	c.pallium(t, "exec", "--one-shot", object{"network": hops}.String(), "sh", "-c", fetch+services.WebIPv4Name).
		expect(t, 0, c.lab.HTTPProxy.IPv4.String(), "")

	// This session uses everything else at once.
	network, m := `"chain": [{"type": "dummy", "dns": ["`+public4+`"]}, {"type": "dummy"}], `+forwardings(forwardTCP), machine{}
	if c.account == nil {
		m = newMachine(t)
		addTap(t, c.host, m)
		network += `, "bridge": {"dhcp": true, "routes": ["0.0.0.0/0", "::/0"], "eth_bridge": {"devices": ["tap0"]}}`
	}
	s := c.start(t, "{"+network+"}")
	for index := range s.state(t).Chain {
		s.host(t, index).expectSeenAs(t, public4, client.IPv4)
		s.host(t, index).expectSeenAs(t, public6, client.IPv6)
	}
	if c.account == nil {
		m.configure(t)
		m.expectSeenAs(t, public4, client.IPv4)
		m.waitForIPv6(t)
		m.expectSeenAs(t, public6, client.IPv6)
		c.expectSeenAs(t, public4, client.IPv4)
	}
	const servers = "nameserver " + public4 + "\n"
	c.pallium(t, "exec", s.profile, "sh", "-c", fetch+services.WebIPv4Name).expect(t, 0, client.IPv4.String(), "")
	c.pallium(t, "exec", s.profile, "sh", "-c", "httpd -p 127.0.0.1:8000 -h /etc").expect(t, 0, "", "")
	if got := c.shell(t, "curl -sS --max-time 20 http://127.0.0.1:1337/resolv.conf"); got+"\n" != servers {
		t.Errorf("got %q through the forwarded port", got)
	}
	runCommand(t, c.command("shell", s.profile), "cat /etc/resolv.conf\n").expect(t, 0, servers, "")
	directory := c.ownDir(t)
	c.pallium(t, "cp", "--from", s.profile, "/etc/resolv.conf", filepath.Join(directory, "copy")).expect(t, 0, "", "")
	checkFile(t, filepath.Join(directory, "copy"), servers)
	c.pallium(t, "stop", s.profile).expect(t, 0, "", "")
	s.end()

	// A sandbox does not need any programs of the system either, with the exception of runsc for gVisor.
	script := "id -un; pwd; hostname; ls -A /home /old 2>&1; " + fetch + services.WebIPv4Name
	c.pallium(t, "exec", "--one-shot", `{"sandbox": {"virtuser": "guest", "hostname": "empty", "disable_user_namespaces": true}}`, "sh", "-c", script).
		expect(t, 0, "guest\n/home/guest\nempty\nls: /old: No such file or directory\n/home:\nguest\n"+client.IPv4.String(), "")

	profile, packets := filepath.Join(sharedDir(t), "profile.json"), filepath.Join(directory, "packets")
	writeFile(t, profile, `{"run": {"command": ["sh", "-c", "`+fetch+public4+`"]}}`)
	runCommand(t, c.command("debug", "--pyshell"), "capture "+profile+" "+packets+"\n").expect(t, 0,
		client.IPv4.String()+"The command has ended with the exit status 0. The packets are in "+packets+".\n", "")
	content, err := os.ReadFile(filepath.Join(packets, "0-previous.pcap"))
	if err != nil || !bytes.Contains(content, []byte("HTTP/1.1 200 OK")) {
		t.Errorf("the capture has %d bytes and does not contain the answer of the server (%v)", len(content), err)
	}
}
