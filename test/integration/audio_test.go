package integration

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The following tests check that the user hears what the programs in a sandbox play, and that these programs cannot do anything
// else with the PulseAudio daemon.

// toneDuration is the length of the sound that the programs play.
const toneDuration = 2 * time.Second

// playArgs returns a command that plays its input.
func playArgs() []string { return append([]string{"pacat", "--latency-msec=100"}, soundFormat...) }

// TestAudio covers the property "audio".
func TestAudio(t *testing.T) {
	d := newDesktop(t)
	daemon := d.startSound(t)

	t.Run("default", func(t *testing.T) {
		d.testSound(t, `{"audio": true}`, currentUser(t))
		if !privileged() { // Without the property, the programs find the daemon if they run as the same user.
			d.testSound(t, "{}", currentUser(t))
		}
	})
	t.Run("virtual_user", func(t *testing.T) {
		d.testSound(t, `{"audio": true, "virtuser": {"name": "$tmp", "skeleton": false}}`, "tmp")
	})
	if privileged() { // Nobody else can select a user.
		t.Run("other_user", func(t *testing.T) {
			d.testSound(t, `{"audio": true, "user": "nobody"}`, "nobody")
			// The daemon knows its user by the identity as well. Here, the cookie of the user is not that of the daemon.
			configuration := strings.TrimSpace(d.run(t, "sh", "-ec", `cd "$HOME/.config/pulse"; mv cookie original; head --bytes=256 /dev/zero > cookie; pwd`))
			d.testSound(t, `{"audio": true, "user": "nobody", "virtuser": {"name": "$tmp", "skeleton": false}}`, "tmp")
			d.run(t, "mv", configuration+"/original", configuration+"/cookie")
		})
	}
	t.Run("gvisor", func(t *testing.T) {
		d.testSound(t, `{"audio": true, "gvisor": true}`, currentUser(t))
		d.testSound(t, `{"audio": true, "gvisor": true, "virtuser": {"name": "$tmp", "skeleton": false}}`, "tmp")
	})

	inSession := func(name, sandbox string, test func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			check := d.newSessionCheck(t)
			addProfile(t, "audio", fmt.Sprintf(`{"sandbox": %s, "run": {"command": "echo ready; exec sleep 1300"}}`, sandbox))
			f := startWaiting(t, "audio")
			test(t)
			f.end()
			check.nothingRemains()
		})
	}
	inSession("proxy", `{"audio": true}`, func(t *testing.T) { d.testProxy(t, daemon) })
	inSession("proxy_for_gvisor", `{"audio": true, "gvisor": true, "virtuser": "$tmp"}`, testRefusedCommands)

	t.Run("errors", func(t *testing.T) { d.testSoundErrors(t, daemon) }) // This ends the daemon.
	t.Run("restart", func(t *testing.T) {
		check := d.newSessionCheck(t)
		daemon := d.startSound(t)
		addProfile(t, "audio", `{"sandbox": {"audio": true}, "run": {"command": "echo ready; exec sleep 1301"}}`)
		f := startWaiting(t, "audio")
		stop := func() {
			daemon.signal(syscall.SIGTERM)
			daemon.wait()
		}
		stop()
		if got := pallium(t, "exec", "audio", "sh", "-c", "LC_ALL=C pactl info"); got.status != 1 || !strings.Contains(got.stderr, "Connection failure") {
			t.Errorf("got %+v although there is no daemon", got)
		}
		// The programs can use another daemon at the same address.
		daemon = d.startSound(t)
		d.expectTone(t, toneDuration, func() { d.play(t) })
		f.end()
		stop()
		check.nothingRemains()
	})
}

// testSound plays the tone in a new session with the given sandbox, in which the user has the given name.
func (d *desktop) testSound(t *testing.T, sandbox, user string) {
	t.Helper()
	check := d.newSessionCheck(t)
	profile := fmt.Sprintf(`{"sandbox": %s}`, sandbox)
	d.expectTone(t, toneDuration, func() {
		cmd := palliumCommand("exec", profile, "sh", "-c", `whoami; exec "$@"`, "sh")
		cmd.Args = append(cmd.Args, playArgs()...)
		cmd.Stdin = bytes.NewReader(tone(toneDuration))
		got := runCommand(t, cmd, "")
		// The user nobody does not have a home directory, in which the program would store a cookie.
		got.stderr = strings.TrimPrefix(got.stderr, "Failed to load cookie file from cookie: No such file or directory\n")
		got.expect(t, 0, user+"\n", "")
	})
	check.nothingRemains()
}

// testProxy checks what the programs in the running session of the profile "audio" can do with the daemon, apart from playing sound.
func (d *desktop) testProxy(t *testing.T, daemon *frontEnd) {
	// They use another socket, which is also available at the usual place.
	socket := strings.TrimSpace(d.run(t, "sh", "-c", `echo "$XDG_RUNTIME_DIR/pulse/native"`))
	inode := d.run(t, "stat", "--format", "%i", socket)
	for _, path := range []string{socket, `"${PULSE_SERVER#unix:}"`} {
		if got := execIn(t, "audio", "stat --format '%i %a' "+path); got == strings.TrimSpace(inode)+" 777\n" || !strings.HasSuffix(got, " 600\n") {
			t.Errorf("%s: the programs have access to the socket of the daemon: %s", path, got)
		}
	}
	// The daemon identifies them as the user, and they cannot share memory with it.
	information := execIn(t, "audio", "LC_ALL=C pactl info; LC_ALL=C pactl list clients")
	for _, want := range []string{"\nUser Name: " + d.account.Username + "\n", "\nDefault Sink: out\n", "application.name = \"pactl\""} {
		if !strings.Contains(information, want) {
			t.Errorf("the output of pactl does not contain %q:\n%s", want, information)
		}
	}
	testRefusedCommands(t)
	d.testProperties(t, daemon)

	// The settings of the devices are available to them.
	execIn(t, "audio", "pactl set-sink-volume out 50%")
	if volume := d.run(t, "pactl", "get-sink-volume", "out"); !strings.Contains(volume, " 50% ") {
		t.Errorf("got the volume %s", volume)
	}
	execIn(t, "audio", "pactl set-sink-volume out 100%")

	// They can also record. Here, this is what they play themselves.
	recorder := startPallium(t, append([]string{"exec", "audio", "parec", "--device=out.monitor", "--latency-msec=50"}, soundFormat...)...)
	recorder.whileRunning(func() error {
		if recorder.text() == "" {
			return fmt.Errorf("the recording does not begin")
		}
		return nil
	})
	d.expectTone(t, toneDuration, func() { d.play(t) })
	if got := analyze([]byte(recorder.text())); got.duration < toneDuration/2 || got.share < 0.7 {
		t.Errorf("the programs have recorded %+v", got)
	}
	recorder.end()
}

// testProperties checks that programs cannot load a module by the description of their sound.
func (d *desktop) testProperties(t *testing.T, daemon *frontEnd) {
	t.Helper()
	count := func() int { return strings.Count(daemon.text(), "Unable to load module-ladspa-sink") }
	before := count()
	line := "head --bytes=8820 /dev/zero | pacat --property=filter.apply=ladspa-sink --property=filter.apply.ladspa-sink.parameters=plugin=missing " +
		strings.Join(soundFormat, " ")
	execIn(t, "audio", line)
	d.run(t, "sh", "-c", line) // The user can do it.
	daemon.whileRunning(func() error {
		if count() == before {
			return fmt.Errorf("the daemon does not load the module:\n%s", daemon.text())
		}
		return nil
	})
	if got := count() - before; got != 1 {
		t.Errorf("the daemon has tried to load the module %d times", got)
	}
}

// play plays the tone in the running session of the profile "audio".
func (d *desktop) play(t *testing.T) {
	t.Helper()
	cmd := palliumCommand(append([]string{"exec", "audio"}, playArgs()...)...)
	cmd.Stdin = bytes.NewReader(tone(toneDuration))
	runCommand(t, cmd, "").expect(t, 0, "", "")
}

// testRefusedCommands checks that programs cannot use the daemon for something outside of the sandbox.
func testRefusedCommands(t *testing.T) {
	t.Helper()
	for _, command := range []string{"load-module module-null-sink", "unload-module 0", "exit"} {
		pallium(t, "exec", "audio", "sh", "-c", "LC_ALL=C pactl "+command).expect(t, 1, "", "Failure: Access denied\n")
	}
}

// testSoundErrors checks what the user gets to know if programs cannot use sound. In all cases, the program does not start.
func (d *desktop) testSoundErrors(t *testing.T, daemon *frontEnd) {
	check := d.newSessionCheck(t)
	expect := func(want string, env ...string) {
		t.Helper()
		cmd := palliumCommand("exec", `{"sandbox": {"audio": true}}`, "echo", "started")
		cmd.Env = append(os.Environ(), env...)
		got := runCommand(t, cmd, "")
		if got.status != 1 || got.stdout != "" || !strings.HasPrefix(got.stderr, "Error: cannot provide sound: "+want) {
			t.Errorf("%q: got %+v, want the error %s", env, got, want)
		}
	}
	missing := filepath.Join(d.directory, "missing")
	expect("the PulseAudio daemon of the user is not running, because there is no socket at "+missing+". Start it, or set the environment "+
		"variable PULSE_SERVER to its address\n", "PULSE_SERVER="+missing)
	expect(`the environment variable PULSE_SERVER contains "a/b", which is not the address of a server`, "PULSE_SERVER=a/b")
	other := filepath.Join(d.directory, "other")
	listener, err := net.Listen("unix", other)
	if err == nil {
		defer listener.Close()
		err = os.Chmod(other, 0o777)
	}
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	expect("cannot use the PulseAudio daemon at "+other+": ", "PULSE_SERVER="+other)

	daemon.signal(syscall.SIGTERM)
	daemon.wait()
	expect("the PulseAudio daemon of the user is not running, because there is no socket at " +
		strings.TrimSpace(d.run(t, "sh", "-c", `echo "$XDG_RUNTIME_DIR/pulse/native"`)) + " or ")
	check.nothingRemains()
}
