package integration

import (
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/test/services"
	"github.com/blechschmidt/pallium/test/vm/guard"
)

// The following tests run on unmodified systems of several distributions, where somebody has only downloaded a release, or uses
// install.sh. All other tests run in a virtual machine that contains everything pallium can use.

// TestRelease checks that everything the executable contains works on this system, for root and other users.
func TestRelease(t *testing.T) {
	guard.RequireVM(t)
	t.Run("static", testStatic)
	t.Run("information", testReleaseInformation)
	c := newReleaseClient(t)
	t.Run("root", func(t *testing.T) {
		testUsage(t, c)
		t.Run("fixed_paths", func(t *testing.T) { testFixedPaths(t, c) })
	})
	t.Run("tester", func(t *testing.T) {
		tester := c.asTester(t)
		if value, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); err == nil && strings.TrimSpace(string(value)) == "1" {
			testAppArmor(t, tester)
		}
		if testUsage(t, tester) {
			t.Run("fixed_paths", func(t *testing.T) { testFixedPaths(t, tester) })
		}
	})
}

// TestInstallation runs install.sh, which compiles pallium and installs it together with Tor and gVisor, and uses all of them. It needs
// the servers of the distribution and of these projects, so it only runs on demand.
func TestInstallation(t *testing.T) {
	guard.RequireVM(t)
	// The harness has put the executable of a release there. This session with it loads all kernel modules that pallium needs, because
	// install.sh updates the system. On Arch Linux, this can delete the modules of the running kernel, so that a user would have to
	// restart the system.
	t.Run("before", func(t *testing.T) { testTorExample(t, newReleaseClient(t)) })
	if err := os.Remove("/usr/local/bin/pallium"); err != nil {
		t.Fatal(err)
	}
	install := func(t *testing.T, options ...string) string {
		t.Helper()
		cmd := exec.Command("sh", append([]string{"../../install.sh", "--noconfirm"}, options...)...)
		// This takes several minutes, so the output is not only there at the end.
		var output bytes.Buffer
		cmd.Stdout, cmd.Stderr = io.MultiWriter(os.Stdout, &output), os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("install.sh %q: %v", options, err)
		}
		return output.String()
	}

	install(t)
	if t.Failed() {
		return
	}
	t.Run("programs", func(t *testing.T) {
		description := pallium(t, "debug").stdout
		t.Log(description)
		for name, want := range map[string]string{"tor": thisMachine.shell(t, "command -v tor"), "runsc": "/usr/local/lib/pallium/runsc"} {
			if !regexp.MustCompile(`(?m)^` + name + ` +\| ` + strings.TrimSpace(want) + `$`).MatchString(description) {
				t.Errorf("pallium does not use %s as %s", want, name)
			}
		}
		for _, path := range []string{"/usr/local/go", "/root/go", "/root/.cache/go-build"} {
			if _, err := os.Lstat(path); err == nil {
				t.Errorf("the script has left %s behind", path)
			}
		}
	})
	t.Run("again", func(t *testing.T) { // There is nothing left to do.
		output := install(t, "--dependencies-only")
		// On Arch Linux, the first run has updated the kernel.
		if !regexp.MustCompile(`^Pallium Installation Script\nDetected package manager: \S+\n$`).MatchString(strings.TrimSuffix(output, newKernel)) {
			t.Errorf("got %q", output)
		}
	})
	c := newPalliumClient(t, services.Tor)
	c.forEachUser(t, func(t *testing.T, c palliumClient) { testUsage(t, c) })
	t.Run("test_dependencies", func(t *testing.T) {
		if likeRHEL := `. /etc/os-release; case " $ID $ID_LIKE " in *" rhel "*) echo yes ;; esac`; thisMachine.shell(t, likeRHEL) != "" {
			got := runCommand(t, exec.Command("sh", "../../install.sh", "--noconfirm", "--test-dependencies"), "")
			if got.status != 1 || got.stderr != noQEMU {
				t.Errorf("got %+v", got)
			}
			return
		}
		install(t, "--dependencies-only", "--test-dependencies")
		for _, program := range [][]string{{"go", "version"}, {"qemu-system-x86_64", "--version"}, {"qemu-img", "--version"}} {
			if got := runCommand(t, exec.Command(program[0], program[1:]...), ""); got.status != 0 {
				t.Errorf("%q: got %+v", program, got)
			}
		}
	})
}

func kernelRelease(t *testing.T) string {
	t.Helper()
	var system unix.Utsname
	if err := unix.Uname(&system); err != nil {
		t.Fatal(err)
	}
	return unix.ByteSliceToString(system.Release[:])
}

func kernelIsAtLeast(t *testing.T, major, minor int) bool {
	t.Helper()
	var version [2]int
	if _, err := fmt.Sscanf(kernelRelease(t), "%d.%d", &version[0], &version[1]); err != nil {
		t.Fatal(err)
	}
	return slices.Compare(version[:], []int{major, minor}) >= 0
}

// testStatic checks that the executable does not need anything from the system.
func testStatic(t *testing.T) {
	path, err := exec.LookPath("pallium")
	if err != nil {
		t.Fatal(err)
	}
	program, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	for _, segment := range program.Progs {
		if segment.Type == elf.PT_INTERP || segment.Type == elf.PT_DYNAMIC {
			t.Errorf("the executable is not static, it has a segment of the type %v", segment.Type)
		}
	}
}

func testReleaseInformation(t *testing.T) {
	description := pallium(t, "debug")
	t.Log(description.stdout)
	if description.status != 0 || description.stderr != "" {
		t.Errorf("got %+v", description)
	}
	for _, program := range []string{"tor", "runsc"} {
		if _, err := exec.LookPath(program); err == nil {
			t.Errorf("the program %s exists on this system, so the test would not show whether pallium contains it", program)
		}
		found := false
		for line := range strings.Lines(description.stdout) {
			name, value, _ := strings.Cut(line, "|")
			found = found || strings.TrimSpace(name) == program && strings.HasPrefix(value, " part of pallium, in ")
		}
		if !found {
			t.Errorf("pallium does not contain %s", program)
		}
	}
	licenses := pallium(t, "licenses")
	for _, name := range []string{"tor", "openssl", "libevent", "gvisor", "go"} {
		if licenses.status != 0 || !strings.Contains(licenses.stdout, "=== BEGIN "+name+".txt ===\n") {
			t.Errorf("the license %s is missing", name)
		}
	}
}

// newReleaseClient starts a lab with a Tor network. Its relays are processes of the program that is part of pallium, because this
// system does not have another one.
func newReleaseClient(t *testing.T) palliumClient {
	t.Helper()
	// The first session unpacks the program, even if it cannot connect to any network.
	f := startPallium(t, "exec", "--one-shot", object{"network": chainOf(object{"type": "tor"})}.String(), "true")
	defer f.end()
	var directory string
	eventually(t, func() error {
		matches, err := filepath.Glob(filepath.Join(palliumDirs(t).Cache(), "tor-*"))
		if err != nil || len(matches) != 1 {
			return fmt.Errorf("there are the directories %q with Tor (%v)", matches, err)
		}
		directory = matches[0]
		return nil
	})
	programs := sharedDir(t)
	writeProgram(t, filepath.Join(programs, "tor"), fmt.Sprintf(`LD_LIBRARY_PATH=%[1]s/lib exec %[1]s/tor "$@"`, directory))
	path := os.Getenv("PATH")
	os.Setenv("PATH", programs+":"+path)
	defer os.Setenv("PATH", path) // The sessions have to find the program without it.
	return newPalliumClient(t, services.Tor)
}

// testAppArmor checks what pallium says on a system that restricts user namespaces, and that the profile in the README is a
// solution.
func testAppArmor(t *testing.T, c palliumClient) {
	got := c.pallium(t, "exec", "--one-shot", "{}", "true")
	if got.status != 1 || !strings.Contains(got.stderr, "kernel.apparmor_restrict_unprivileged_userns=1") {
		t.Errorf("got %+v without an AppArmor profile", got)
	}
	profile, command := documentedAppArmorProfile(t)
	writeFile(t, "/etc/apparmor.d/pallium", profile)
	thisMachine.shell(t, command)
}

// testUsage uses the programs for which most people install pallium. It returns whether the user can use pallium on this system.
func testUsage(t *testing.T, c palliumClient) bool {
	uid := "0"
	if c.account != nil {
		uid = c.account.Uid
		// Red Hat has added this feature of later versions to its kernel.
		if !kernelIsAtLeast(t, 5, 11) && !strings.Contains(kernelRelease(t), ".el8") {
			c.pallium(t, "exec", "--one-shot", "{}", "true").expect(t, 1, "", "Error: cannot set up hop 0 (dummy): cannot create the "+
				"namespaces: cannot create an overlay for /etc (without root privileges, this requires Linux 5.11 or later, and nothing "+
				"may be mounted below the directory): mount /etc: operation not permitted\n")
			return false
		}
	}
	t.Run("session", func(t *testing.T) {
		c.pallium(t, "exec", "--one-shot", "{}", "id", "-u").expect(t, 0, uid+"\n", "")
	})
	t.Run("tor", func(t *testing.T) { testTorExample(t, c) })
	for name, isGVisor := range map[string]bool{"sandbox": false, "gvisor": true} {
		t.Run(name, func(t *testing.T) {
			// The sessions share the home directory of the virtual user, who does not see that of the real one.
			profile := object{
				"network": chainOf(object{"type": "tor", "quiet": true}), "sandbox": object{"virtuser": "release", "gvisor": isGVisor},
			}.String()
			if isGVisor && !kernelIsAtLeast(t, 5, 3) {
				c.pallium(t, "exec", "--quiet", "--one-shot", profile, "true").expect(t, 1, "", "Error: cannot set up hop 1 (dummy): "+
					"cannot create the namespaces: gVisor requires Linux 5.3 or later: function not implemented\n")
				return
			}
			for _, test := range []struct{ script, want string }{
				{"echo content > file; id -un; pwd", "release\n/home/release\n"},
				{"cat file; rm file", "content\n"},
				{"uname -r | grep -q gvisor && echo gVisor || uname -r", map[bool]string{true: "gVisor", false: kernelRelease(t)}[isGVisor] + "\n"},
				{"curl -sS --max-time 60 http://" + services.WebIPv4Name, c.lab.Tor.Exit.IPv4.String()},
			} {
				c.pallium(t, "exec", "--quiet", "--one-shot", profile, "sh", "-ec", "cd; "+test.script).expect(t, 0, test.want, "")
			}
		})
	}
	return true
}

// testTorExample runs the first example of the documentation.
func testTorExample(t *testing.T, c palliumClient) {
	// install.sh has created the profile for root.
	if _, err := os.Stat("/etc/pallium/profiles/tor.json"); err != nil || c.account != nil {
		c.addProfile(t, "tor", readFile(t, "../../extra/profiles/tor.json"))
	}
	got := c.pallium(t, "exec", "--quiet", "--one-shot", "tor", "curl", "-sS", "--max-time", "60", "--cacert", c.lab.AuthorityFile,
		"https://check.torproject.org/api/ip")
	if got.status != 0 || !strings.Contains(got.stdout, `"IsTor":true`) {
		t.Errorf("got %+v", got)
	}
}

// testFixedPaths checks that Tor does not use any file in the directory for which the Tor Project has built it.
func testFixedPaths(t *testing.T, c palliumClient) {
	const directory = "/var/tmp/dist"
	t.Cleanup(func() { os.RemoveAll(directory) })
	watch, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(watch)
	for _, name := range []string{
		"tor/etc/tor/torrc-defaults", "tor/etc/tor/torrc", "tor/share/tor/geoip", "tor/share/tor/geoip6", "openssl/ssl/openssl.cnf",
	} {
		path := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, "")
		if _, err := unix.InotifyAddWatch(watch, path, unix.IN_OPEN); err != nil {
			t.Fatal(err)
		}
	}
	// isUsed says whether a program has opened one of the files since the last call.
	isUsed := func() bool {
		n, err := unix.Read(watch, make([]byte, 4096))
		if err != nil && err != unix.EAGAIN {
			t.Fatal(err)
		}
		return n > 0
	}
	c.pallium(t, "exec", "--quiet", "--one-shot", object{"network": chainOf(object{"type": "tor"})}.String(), "true").expect(t, 0, "", "")
	if isUsed() {
		t.Error("Tor uses files of the directory " + directory)
	}
	// Without the settings of pallium, it does. Otherwise, this test would not show anything.
	matches, err := filepath.Glob(filepath.Join(palliumDirs(t).Cache(), "tor-*"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("there are the directories %q with Tor (%v)", matches, err)
	}
	cmd := exec.Command(filepath.Join(matches[0], "tor"), "--verify-config", "--ignore-missing-torrc", "-f", "/nonexistent")
	cmd.Env = []string{"LD_LIBRARY_PATH=" + filepath.Join(matches[0], "lib"), "HOME=" + t.TempDir()}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if !isUsed() {
		t.Error("Tor does not use any file of the directory " + directory + " even without the settings of pallium. Are its paths different now?")
	}
}
