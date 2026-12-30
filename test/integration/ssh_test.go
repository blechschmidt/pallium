package integration

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/terminal"
	"github.com/blechschmidt/pallium/test/services"
)

// sshHop returns a hop that uses the SSH server. The key of the user is part of the configuration of the client.
func sshHop(lab *services.Lab, address netip.Addr) object {
	return object{"type": "ssh", "destination": lab.SSH.Username + "@" + address.String()}
}

// withArgs returns the hop with arguments for the program ssh.
func (o object) withArgs(args ...string) object { return o.with("ssh_args", args) }

func TestSSH(t *testing.T) { newPalliumClient(t, services.SSH, services.SOCKS).forEachUser(t, testSSH) }

func testSSH(t *testing.T, c palliumClient) {
	server := c.lab.SSH
	hop := sshHop(c.lab, server.IPv4)
	t.Run("egress", func(t *testing.T) {
		c.testEgress(t, chainOf(hop), server.Addresses, server.IPv4, largeDownload)
		c.testExit(t, chainOf(sshHop(c.lab, server.IPv6)), server.Addresses, server.IPv6)
	})
	t.Run("without_dns", func(t *testing.T) {
		before := len(c.lab.DNS.Queries())
		s := c.start(t, chainOf(hop).String())
		c.pallium(t, "exec", s.profile, "curl", "-sS", "--max-time", "60", "https://"+public4).expect(t, 0, server.IPv4.String(), "")
		s.exec(t, 1, `cat /etc/resolv.conf; if timeout 20 getent hosts "$1"; then exit 1; fi`, services.WebName)
		if queries := c.lab.DNS.Queries()[before:]; len(queries) > 0 {
			t.Errorf("unexpected queries: %v", queries)
		}
	})
	t.Run("tcp_dns", func(t *testing.T) { // ssh does not support UDP.
		for _, servers := range [][]string{{"tcp://" + public4}, {public4, public6}} {
			c.testNames(t, chainOf(hop.with("dns", servers)), "tcp", server.Addresses, server.IPv4)
		}
	})
	t.Run("local_user", func(t *testing.T) { c.testLocalUser(t) })
	t.Run("real_home", func(t *testing.T) {
		c.useHome(t, c.owner(t))
		c.writeHome(t, c.owner(t), ".ssh/config", c.sshAlias(t, "in-home"))
		cmd := c.command("exec", "--one-shot", object{"network": chainOf(object{"type": "ssh", "destination": "in-home"})}.String(),
			"curl", "-sS", "--max-time", "60", "http://"+public4)
		cmd.Env = append(cmd.Environ(), "HOME=/nonexistent") // ssh takes the directory from the list of users.
		runCommand(t, cmd, "").expect(t, 0, server.IPv4.String(), "")
	})
	t.Run("configuration_of_root", func(t *testing.T) { c.testConfigurationOfRoot(t) })
	t.Run("timeout", func(t *testing.T) {
		slow := hop.with("timeout", 1.5).withArgs("-v", "-o", "ProxyCommand=sleep 1000")
		begin := time.Now()
		got := c.pallium(t, "exec", "--one-shot", object{"network": chainOf(slow)}.String(), "true")
		const want = "Error: cannot set up hop 0 (ssh): ssh has not connected to the server within 1.5s\nOpenSSH_"
		if duration := time.Since(begin); got.status != 1 || !strings.HasPrefix(got.stderr, want) || duration > 20*time.Second {
			t.Errorf("got %+v after %v, want an error that begins with %q", got, duration, want)
		}
	})
	const background = "ssh has ended without an error. It must not go into the background, see ForkAfterAuthentication in ssh_config(5)"
	t.Run("error_output", func(t *testing.T) {
		created := filepath.Join(c.ownDir(t), "created")
		for name, test := range map[string]struct {
			hop  object
			want string
		}{
			"port":     {hop.withArgs("-p", "1"), "ssh: connect to host 198.51.100.30 port 1: Connection refused"},
			"option":   {hop.withArgs("-o", "NoSuchOption=yes"), "command-line: line 0: Bad configuration option: nosuchoption"},
			"host key": {hop.withArgs("-o", "GlobalKnownHostsFile=/dev/null", "-o", "BatchMode=yes"), "Host key verification failed."},
			"login": {
				hop.withArgs("-o", "PubkeyAuthentication=no", "-o", "BatchMode=yes"),
				"alice@198.51.100.30: Permission denied (publickey,password).",
			},
			"background": {hop.withArgs("-f"), background},
			// This is a strange name of a server, but not an option.
			"destination": {hop.with("destination", "-oProxyCommand=touch "+created), "hostname contains invalid characters"},
		} {
			got := c.pallium(t, "exec", "--one-shot", object{"network": chainOf(test.hop)}.String(), "true")
			want := "Error: cannot set up hop 0 (ssh): "
			if !strings.HasPrefix(test.want, "ssh has ended") {
				want += "ssh has ended: exit status 255\n"
			}
			if want += test.want + "\n"; got.status != 1 || got.stderr != want {
				t.Errorf("%s: got %+v, want the error %q", name, got, want)
			}
		}
		if _, err := os.Stat(created); err == nil {
			t.Error("ssh has executed a part of the destination")
		}
	})
	t.Run("background", func(t *testing.T) {
		// ssh goes there after the local command, but it is a proxy before that. The session has already started then.
		started := filepath.Join(c.ownDir(t), "started")
		wait := fmt.Sprintf("LocalCommand=until test -e %s; do sleep 0.1; done", started)
		s := c.start(t, chainOf(hop.withArgs("-f", "-o", "PermitLocalCommand=yes", "-o", wait)).String())
		writeFile(t, started, "")
		s.waitForText(fmt.Sprintf("The hop does not work any more, so its traffic is blocked. hop=0 reason=%q", background))
		s.last(t).expectUnreachable(t, public4+":80")
	})
	t.Run("other forwardings", func(t *testing.T) {
		// Settings of the user have no effect on what pallium needs, and vice versa.
		c.useHome(t, c.owner(t))
		c.writeHome(t, c.owner(t), ".ssh/config", "ClearAllForwardings yes\nDynamicForward 1081\n")
		s := c.start(t, chainOf(hop).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		if s.exec(t, 0, "ss -Hltn sport = 1081") == "" {
			t.Error("ssh ignores the forwarding of the user")
		}
	})
	t.Run("messages", func(t *testing.T) {
		// The user sees the messages of a successful start as well, unless they do not want to.
		talkative := hop.withArgs("-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no")
		const want = "Warning: Permanently added '198.51.100.30' (ED25519) to the list of known hosts."
		for hop, want := range map[*object]string{new(talkative): want, new(talkative.with("quiet", true)): ""} {
			got := c.pallium(t, "exec", "--one-shot", object{"network": chainOf(*hop)}.String(), "true")
			if strings.TrimSpace(got.stderr) != want || got.status != 0 {
				t.Errorf("got %+v, want the message %q", got, want)
			}
		}
	})
	t.Run("questions", func(t *testing.T) { c.testQuestions(t, hop) })
	t.Run("master_connection", func(t *testing.T) { c.testMasterConnection(t) })
	t.Run("failure", func(t *testing.T) {
		c.testFailedProgram(t, hop, "ssh", 1080, server.Addresses, netip.AddrPortFrom(server.IPv4, server.Port))
	})
	t.Run("end", func(t *testing.T) { c.testEnd(t, hop) })
}

// owner returns the user who runs pallium.
func (c palliumClient) owner(t *testing.T) *user.User {
	t.Helper()
	if c.account != nil {
		return c.account
	}
	account, err := user.Lookup("root")
	if err != nil {
		t.Fatal(err)
	}
	return account
}

// useHome gives a user of the client an empty home directory until the end of the test. Only the client sees it.
func (c palliumClient) useHome(t *testing.T, account *user.User) {
	t.Helper()
	options := fmt.Sprintf("mode=0700,uid=%s,gid=%s", account.Uid, account.Gid)
	err := c.lab.Client.Do(func() error { return unix.Mount("tmpfs", account.HomeDir, "tmpfs", 0, options) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.lab.Client.Do(func() error { return unix.Unmount(account.HomeDir, unix.MNT_DETACH) }); err != nil {
			t.Error(err)
		}
	})
}

// writeHome creates a file in a directory of useHome that only the user can read.
func (c palliumClient) writeHome(t *testing.T, account *user.User, name, content string) {
	t.Helper()
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if uidErr != nil || gidErr != nil {
		t.Fatalf("the user %+v has an invalid ID", account)
	}
	err := c.lab.Client.Do(func() error {
		path := filepath.Join(account.HomeDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return err
		}
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
		return os.Chown(filepath.Dir(path), uid, gid)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// sshAlias returns a part of a configuration file for ssh that gives the server another name.
func (c palliumClient) sshAlias(t *testing.T, name string) string {
	t.Helper()
	server := c.lab.SSH
	return fmt.Sprintf("Host %s\n\tHostName %s\n\tUser %s\n\tIdentityFile %s\n", name, server.IPv4, server.Username, server.KeyFile)
}

// testLocalUser runs ssh as another user of the client, which only root can do.
func (c palliumClient) testLocalUser(t *testing.T) {
	account := testerAccount(t)
	key, err := os.ReadFile(c.lab.SSH.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	c.useHome(t, account)
	config := strings.ReplaceAll(c.sshAlias(t, "in-home"), c.lab.SSH.KeyFile, "~/.ssh/key")
	c.writeHome(t, account, ".ssh/config", config)
	c.writeHome(t, account, ".ssh/key", string(key))
	other := account.Username
	if c.account != nil {
		other = "root" // The property has no effect without root privileges.
	}
	s := c.start(t, chainOf(object{"type": "ssh", "destination": "in-home", "user": other}).String())
	s.last(t).expectSeenAs(t, public4, c.lab.SSH.IPv4)
	groups, err := account.GroupIds()
	if err != nil {
		t.Fatal(err)
	}
	c.expectIdentity(t, s.program(t, 0, "ssh"), account, groups)
}

// expectIdentity checks who runs a program of a hop. The groups only matter if pallium runs as root, because other users
// cannot change them.
func (c palliumClient) expectIdentity(t *testing.T, pid int, account *user.User, groups []string) {
	t.Helper()
	status := c.shell(t, fmt.Sprintf("cat /proc/%d/status; tr '\\0' '\\n' < /proc/%[1]d/environ", pid))
	lines := strings.Split(status, "\n")
	for _, want := range []string{
		"Uid:\t" + strings.Repeat(account.Uid+"\t", 3) + account.Uid, "Gid:\t" + strings.Repeat(account.Gid+"\t", 3) + account.Gid,
		"CapEff:\t0000000000000000", "HOME=" + account.HomeDir,
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("%q is missing in the status of the program:\n%s", want, status)
		}
	}
	if c.account != nil {
		return
	}
	match := regexp.MustCompile(`(?m)^Groups:\t(.*?) *$`).FindStringSubmatch(status)
	if match == nil {
		t.Fatalf("the groups are missing:\n%s", status)
	}
	if got, want := slices.Sorted(slices.Values(strings.Fields(match[1]))), slices.Sorted(slices.Values(groups)); !slices.Equal(got, want) {
		t.Errorf("the program has the groups %v, want %v", got, want)
	}
}

// program returns the process ID of the program with a name in the namespaces of a hop.
func (s clientSession) program(t *testing.T, hop int, name string) int {
	t.Helper()
	namespace, namespaceErr := namespaceOf(s.state(t).Chain[hop].Netns.PID, "pid")
	paths, err := filepath.Glob("/proc/[0-9]*/comm")
	if err := errors.Join(namespaceErr, err); err != nil {
		t.Fatal(err)
	}
	var found []int
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(content)) != name {
			continue
		}
		pid, err := strconv.Atoi(strings.Split(path, "/")[2])
		if err != nil {
			t.Fatal(err)
		}
		if other, err := namespaceOf(pid, "pid"); err == nil && other == namespace {
			found = append(found, pid)
		}
	}
	if len(found) != 1 {
		t.Fatalf("hop %d has the processes %v with the name %s, want one", hop, found, name)
	}
	return found[0]
}

// testConfigurationOfRoot checks that ssh accepts configuration files that belong to root. Without root privileges, root
// does not exist in the namespaces of a session.
func (c palliumClient) testConfigurationOfRoot(t *testing.T) {
	c.useHome(t, c.owner(t))
	script := `
		mkdir -p /etc/ssh/ssh_config.d /etc/ssh/linked; echo "$1" > /etc/ssh/ssh_config.d/test.conf; echo "$2" > /etc/ssh/linked/file
		ln -sf ../linked/file /etc/ssh/ssh_config.d/link.conf; mkdir -p "$4/.ssh"; echo "$3" > "$4/.ssh/config"`
	c.run(t, script, c.sshAlias(t, "in-directory"), c.sshAlias(t, "behind-link"), "Include included\n"+c.sshAlias(t, "in-home"), c.owner(t).HomeDir)
	c.run(t, `echo "$1" > "$2/.ssh/included"; chown "$3" "$2/.ssh"`, c.sshAlias(t, "included"), c.owner(t).HomeDir, c.owner(t).Uid)
	t.Cleanup(func() {
		c.shell(t, "rm -rf /etc/ssh/ssh_config.d/test.conf /etc/ssh/ssh_config.d/link.conf /etc/ssh/linked")
	})
	profile := func(destination string) string {
		return object{"network": chainOf(object{"type": "ssh", "destination": destination})}.String()
	}
	for _, destination := range []string{"in-directory", "behind-link", "in-home", "included"} {
		got := c.pallium(t, "exec", "--one-shot", profile(destination), "curl", "-sS", "--max-time", "60", "http://"+public4)
		if got.status != 0 || got.stdout != c.lab.SSH.IPv4.String() {
			t.Errorf("%s: got %+v", destination, got)
		}
	}
	// ssh refuses to use what others could have changed.
	c.shell(t, "chmod o+w /etc/ssh/ssh_config.d/test.conf")
	c.pallium(t, "exec", "--one-shot", profile("in-directory"), "true").expect(t, 1, "", "Error: cannot set up hop 0 (ssh): ssh has ended: "+
		"exit status 255\nBad owner or permissions on /etc/ssh/ssh_config.d/test.conf\n")
}

// run runs a script with arguments as root on the client.
func (c palliumClient) run(t *testing.T, script string, args ...string) {
	t.Helper()
	cmd := c.lab.Client.Command(context.Background(), "sh", append([]string{"-ec", script, "sh"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the script %q has failed: %v\n%s", script, err, out)
	}
}

// testQuestions answers the questions of ssh in the terminal in which pallium runs.
func (c palliumClient) testQuestions(t *testing.T, hop object) {
	const timeout = 6 // seconds
	password := c.lab.SSH.Password
	hop = hop.withArgs("-o", "PubkeyAuthentication=no", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=/dev/null")
	const command = `read -r line; echo "The program has got: $line"; read -r line`
	profile := filepath.Join(sharedDir(t), "profile.json")
	// start starts a session. At the end of the test, the terminal must have the same mode as before.
	start := func(t *testing.T, hop object) (*terminalUser, *frontEnd) {
		t.Helper()
		writeFile(t, profile, object{"network": chainOf(hop), "run": object{"command": command}}.String())
		u := newTerminalUser(t, terminal.Size{Rows: 25, Columns: 200})
		mode := u.mode()
		p := startProcess(t, c.command("run", profile), u.use)
		t.Cleanup(func() {
			if now := u.mode(); now != mode {
				t.Errorf("the mode of the terminal was %+v, and is %+v now", mode, now)
			}
		})
		u.expect("The authenticity of host '198.51.100.30 (198.51.100.30)' can't be established.")
		u.expect("(yes/no/[fingerprint])? ")
		return u, p
	}

	t.Run("answers", func(t *testing.T) {
		check := c.newSessionCheck(t)
		u, p := start(t, hop)
		u.enter("yes\r")
		u.expect("yes\r\nWarning: Permanently added")
		u.expect("alice@198.51.100.30's password: ")
		u.enter("wrong\r")
		u.expect("Permission denied, please try again.")
		u.expect("alice@198.51.100.30's password: ")
		expectSecret(t, password, c.sessions(t))
		u.enter(password + "\r")
		u.enter("text\r")
		u.expect("The program has got: text")
		expectSecret(t, password, c.sessions(t))
		c.pallium(t, "exec", profile, "curl", "-sS", "--max-time", "60", "http://"+public4).expect(t, 0, c.lab.SSH.IPv4.String(), "")
		u.enter("\r")
		if status := p.wait(); status != 0 {
			t.Errorf("got the status %d", status)
		}
		if seen := u.seen.String(); strings.Contains(seen, password) || strings.Contains(seen, "wrong") {
			t.Errorf("the terminal has shown a password: %q", seen)
		}
		check.nothingRemains()
	})
	t.Run("interrupt", func(t *testing.T) {
		check := c.newSessionCheck(t)
		u, p := start(t, hop.with("timeout", timeout))
		u.enter("yes\r")
		u.expect("password: ")
		if u.mode().Lflag&unix.ECHO != 0 {
			t.Error("the terminal would show the password")
		}
		select {
		case <-p.ended:
			t.Fatal("the session has not waited for the answer")
		case <-time.After((timeout + 1) * time.Second): // The time that the user needs does not count.
		}
		u.enter("\x03")
		if status := p.wait(); status != 128+int(unix.SIGINT) {
			t.Errorf("got the status %d", status)
		}
		check.nothingRemains()
	})
	t.Run("job control", func(t *testing.T) {
		check := c.newSessionCheck(t)
		writeFile(t, profile, object{"network": chainOf(hop), "run": object{"command": command}}.String())
		u := newTerminalUser(t, terminal.Size{Rows: 25, Columns: 200})
		mode := u.mode()
		shell := startProcess(t, c.program("bash", "--norc", "--noprofile", "-i"), u.use)
		run := func() {
			t.Helper()
			u.enter("pallium --loglevel ERROR run " + profile + "\r")
			u.expect("(yes/no/[fingerprint])? ")
		}
		// The quotes keep the user from seeing the prompt already when they enter the command.
		u.enter("PS1='pro''mpt> '; set -b\r")
		u.expect("prompt> ")
		// change enters a command and waits until the shell reports a new state of the job. Because of "set -b", it does so at
		// once. The command wait is not suitable: if the job has just been continued, the shell can still think that it is stopped.
		change := func(command, state string) {
			t.Helper()
			before := u.seen.Len()
			u.enter(command + "\r")
			u.expect(state)
			u.enter("echo ready-$((1 + 1))\r")
			u.expect("ready-2")
			u.expect("prompt> ")
			if seen := u.seen.String()[before:]; strings.Contains(seen, "fingerprint") || strings.Contains(seen, "password") {
				t.Errorf("the user sees a question in the background: %q", seen)
			}
		}

		// The user stops pallium and continues it. They see the question again, and what they have typed before does not count.
		run()
		u.enter("n\x1a")
		u.expect("Stopped")
		u.expect("prompt> ")
		u.enter("fg\r")
		u.expect("(yes/no/[fingerprint])? ")
		u.enter("yes\r")
		u.expect("password: ")
		u.enter("\x1a")
		u.expect("Stopped")
		u.expect("prompt> ")
		u.enter("fg\r")
		u.expect("password: ")
		if u.mode().Lflag&unix.ECHO != 0 {
			t.Error("the terminal would show the password")
		}
		// The user stops it and ends it. This does not disturb the shell.
		u.enter("secret\x1a")
		u.expect("Stopped")
		u.expect("prompt> ")
		change("kill %1", "Exit 143")

		// In the background, pallium does not ask anything. The shell tells the user that it has stopped.
		change("pallium --loglevel ERROR run "+profile+" &", "Stopped")
		change("kill %1", "Exit 143")
		change("pallium --loglevel ERROR run "+profile+" &", "Stopped")
		u.enter("fg\r")
		u.expect("(yes/no/[fingerprint])? ")
		u.enter("\x1a")
		u.expect("Stopped")
		u.expect("prompt> ")
		change("bg", "Stopped")
		change("kill %1", "Exit 143")

		// The session ends while the user types the password.
		run()
		u.enter("yes\r")
		u.expect("password: ")
		u.enter("secret")
		c.pallium(t, "stop", profile).expect(t, 0, "", "")
		u.expect("prompt> ")
		u.enter("echo status-$?\r")
		u.expect("status-130")
		u.expect("prompt> ")

		u.enter("exit\r")
		if status := shell.wait(); status != 0 {
			t.Errorf("the shell has ended with the status %d", status)
		}
		if now := u.mode(); now != mode {
			t.Errorf("the mode of the terminal was %+v, and is %+v now", mode, now)
		}
		if seen := u.seen.String(); strings.Contains(seen, "secret") {
			t.Errorf("the terminal has shown a password: %q", seen)
		}
		check.nothingRemains()
	})
	t.Run("executable of root", func(t *testing.T) {
		if c.account != nil {
			t.Skip("only root can run ssh as another user")
		}
		// The program that passes the question on is pallium itself, but the user of ssh cannot execute it.
		path := filepath.Join(t.TempDir(), "pallium")
		c.shell(t, `install -m 700 "$(command -v pallium)" `+path)
		writeFile(t, profile, object{"network": chainOf(hop.with("user", testerAccount(t).Username))}.String())
		u := newTerminalUser(t, terminal.Size{Rows: 25, Columns: 200})
		p := startProcess(t, c.program(path, "run", profile), u.use)
		u.expect("you cannot answer it, because the user of the program is not permitted to execute pallium.")
		u.expect("Host key verification failed.")
		if status := p.wait(); status != 1 {
			t.Errorf("got the status %d", status)
		}
	})
	t.Run("no terminal", func(t *testing.T) {
		got := c.pallium(t, "run", profile)
		if got.status != 1 || !strings.Contains(got.stderr, "ssh has ended: exit status 255\n") || !strings.Contains(got.stderr, "Host key verification failed.") {
			t.Errorf("got %+v", got)
		}
	})
}

// testMasterConnection checks that ssh does not use a connection that already exists outside of the session.
func (c palliumClient) testMasterConnection(t *testing.T) {
	owner, server := c.owner(t), c.lab.SSH
	c.useHome(t, owner)
	// The jump host is the same computer as the server.
	jump := strings.ReplaceAll(c.sshAlias(t, "jump"), server.IPv4.String(), server.IPv6.String())
	c.writeHome(t, owner, ".ssh/config", "ControlMaster auto\nControlPath ~/.ssh/master-%n\n"+c.sshAlias(t, "server")+jump+
		`Match exec "getent hosts `+services.WebName+`"`)
	startMaster := func(t *testing.T, name string) (stop func()) {
		t.Helper()
		p := startProcess(t, c.lab.Client.CommandAs(context.Background(), owner, "ssh", "-N", name), nil)
		p.whileRunning(func() error {
			return c.lab.Client.Do(func() error {
				_, err := os.Stat(filepath.Join(owner.HomeDir, ".ssh/master-"+name))
				return err
			})
		})
		return func() {
			t.Helper()
			p.end()
			eventually(t, func() error { // Otherwise, a later recording could contain the last packets.
				if out := c.shell(t, "ss -Htn state connected exclude time-wait dport = 22"); out != "" {
					return fmt.Errorf("there are still connections: %s", out)
				}
				return nil
			})
		}
	}
	socks := socksHop(c.lab, c.lab.SOCKS.IPv4)
	hop := object{"type": "ssh", "destination": "server"}

	t.Run("server", func(t *testing.T) {
		defer startMaster(t, "server")()
		// From now on, the client itself cannot reach the server any more.
		c.shell(t, fmt.Sprintf(`nft 'table inet blocked { chain output { type filter hook output priority 0; ip daddr %s drop; }; }'`, server.IPv4))
		defer c.shell(t, "nft delete table inet blocked")
		atSSH := c.lab.CaptureServer(t, services.SSH)
		capture := c.lab.Capture(t)
		s := c.start(t, chainOf(socks, hop).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()
		capture.CheckLeaks(t, c.lab.SOCKS.IPv4)
		if got := atSSH.Clients(t, server.Port); !slices.Equal(got, []netip.Addr{c.lab.SOCKS.IPv4}) {
			t.Errorf("the server has got packets from %v, want only the proxy", got)
		}
	})
	t.Run("jump host", func(t *testing.T) {
		hop := hop.withArgs("-J", "jump")
		capture := c.lab.Capture(t)
		s := c.start(t, chainOf(socks, hop).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()
		capture.CheckLeaks(t, c.lab.SOCKS.IPv4)

		defer startMaster(t, "jump")()
		for want, network := range map[string]object{
			// Connections of pallium itself, which looks up names over TCP here, do not count.
			"hop 1 (ssh): ssh uses a connection that does not go through the previous hop": chainOf(
				socks.with("dns", []string{"tcp://" + public4}), hop),
			"hop 0 (ssh): ssh uses a connection that does not go through the network interface eth0": chainOf(hop).with(
				"outbound_interface", "eth0"),
		} {
			c.pallium(t, "exec", "--one-shot", object{"network": network}.String(), "true").expect(t, 1, "", "Error: cannot set up "+want+
				", for example the master connection of another process with a jump host. See ControlPath in ssh_config(5)\n")
		}
		// Without a previous hop, this does not matter.
		s = c.start(t, chainOf(hop).String())
		s.last(t).expectSeenAs(t, public4, server.IPv4)
		s.end()
	})
}

// testFailedProgram ends a program of a hop, which is a proxy for the next one at the given port. The program itself connects
// to at least one of the servers.
func (c palliumClient) testFailedProgram(
	t *testing.T, hop object, program string, port uint16, exit services.Addresses, servers ...netip.AddrPort,
) {
	t.Helper()
	fail := func(t *testing.T, network object, message string) clientSession {
		t.Helper()
		s := c.start(t, network.String())
		s.last(t).expectSeenAs(t, public4, exit.IPv4)
		// The next hop cannot use the proxy itself.
		_, gateway, _ := strings.Cut(s.exec(t, 1, "ip -4 route show default"), "via ")
		s.last(t).expectUnreachable(t, fmt.Sprint(strings.Fields(gateway)[0], ":", port))
		kill(t, s.program(t, 0, program), unix.SIGKILL)
		s.waitForText("The hop does not work any more, so its traffic " + message + " hop=0 reason=\"" + program + " has ended: signal: killed")
		eventually(t, func() error {
			if out := s.exec(t, 0, "ip link show tun0 2>&1 || true"); !strings.Contains(out, "does not exist") {
				return fmt.Errorf("the interface still exists: %s", out)
			}
			return nil
		})
		return s
	}
	network := chainOf(hop.with("dns", []string{public4}))
	t.Run("kill switch", func(t *testing.T) {
		capture := c.lab.Capture(t)
		s := fail(t, network, "is blocked.")
		for _, address := range []string{public4 + ":80", "[" + public6 + "]:80", public4 + ":53", servers[0].String()} {
			s.last(t).expectUnreachable(t, address)
		}
		s.end()
		var allowed []netip.Addr
		for _, server := range servers {
			allowed = append(allowed, server.Addr())
		}
		capture.CheckLeaksToAny(t, allowed...)
		if text := s.text(); strings.Count(text, "\n") != 2 {
			t.Errorf("got the messages %q, want one", text)
		}
	})
	t.Run("no kill switch", func(t *testing.T) {
		s := fail(t, network.with("kill_switch", false), "bypasses it.")
		s.last(t).expectSeenAs(t, public4, c.lab.Client.IPv4)
		s.last(t).expectSeenAs(t, public6, c.lab.Client.IPv6)
	})
}
