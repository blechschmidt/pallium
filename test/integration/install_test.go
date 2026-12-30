package integration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/pallium/internal/terminal"
)

// The contents of /etc/os-release on some distributions, as far as they matter.
const (
	debian   = "ID=debian\n"
	fedora   = "ID=fedora\n"
	redHat   = "ID=\"rhel\"\nID_LIKE=\"fedora\"\n"
	centOS   = "ID=\"centos\"\nID_LIKE=\"rhel fedora\"\n"
	arch     = "ID=arch\n"
	openSUSE = "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n"
	alpine   = "ID=alpine\n"
)

// basicTools are the programs that install.sh can expect on every system. It has to install others, or do without them.
var basicTools = []string{
	"cat", "chmod", "cut", "dirname", "gzip", "id", "ln", "mkdir", "mktemp", "mv", "rm", "sed", "sh", "sha256sum", "tar", "uname",
}

// question is what install.sh asks before each step.
const question = "Do you want to continue? (y/n) "

// computer is an imaginary computer on which install.sh runs. Its directories /etc and /usr/local are in the directory of the test, so
// this system does not change. Its package manager only writes down what it should do.
type computer struct {
	t         *testing.T
	directory string
	account   *user.User // who runs the script; nil is root
}

// newComputer returns a computer with curl, but without Go and all programs that pallium needs.
func newComputer(t *testing.T, distribution string, programs ...string) *computer {
	t.Helper()
	c := &computer{t: t, directory: sharedDir(t)}
	for _, name := range []string{"etc", "local", "programs", "tools", "downloads", "packages", "temporary", "home"} {
		if err := os.Mkdir(c.path(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Users without root privileges can create files here.
	for _, name := range []string{"temporary", "home"} {
		if err := os.Chmod(c.path(name), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	c.write("log", "")
	if err := os.Chmod(c.path("log"), 0o666); err != nil {
		t.Fatal(err)
	}
	for _, name := range basicTools {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, c.path("tools", name)); err != nil {
			t.Fatal(err)
		}
	}
	c.write("etc/os-release", distribution)
	for _, name := range []string{"install.sh", "extra/completions/bash/pallium", "extra/profiles/tor.json"} {
		c.write("repository/"+name, readFile(t, "../../"+name))
	}

	c.addPackage("tor", "tor", "exit 0")
	c.addPackage("curl", "curl", c.curl())
	c.addPackage("bzip2", "bzip2", `exec /usr/bin/python3 -I -c 'import bz2, sys; sys.stdout.buffer.write(bz2.decompress(sys.stdin.buffer.read()))'`)
	c.publish(map[string]map[string]string{
		"gvisor": {"runsc": "#!/bin/sh\necho release 1\n", "gvisor-bin/sentry": "sentry", "gvisor-bin/old": "old", "README": "text"},
		"go":     {"go/bin/go": "#!/bin/sh\n" + c.goCommand(), "go/bin/gofmt": "gofmt"},
	})
	c.addProgram("curl", c.curl())
	for _, name := range programs {
		c.addPackageManager(name)
	}
	return c
}

// path returns the path of a file of the computer.
func (c *computer) path(elements ...string) string {
	return filepath.Join(append([]string{c.directory}, elements...)...)
}

func (c *computer) write(name, content string) {
	c.t.Helper()
	path := c.path(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		c.t.Fatal(err)
	}
	writeFile(c.t, path, content)
	if err := os.Chmod(path, 0o644); err != nil {
		c.t.Fatal(err)
	}
}

// addProgram installs a program. It is a shell script, in which the function "log" adds a line to the result of the method calls.
func (c *computer) addProgram(name, script string) {
	c.t.Helper()
	writeProgram(c.t, c.path("programs", name), c.withLog(script))
}

func (c *computer) withLog(script string) string {
	return fmt.Sprintf("log() { echo \"$*\" >> '%s'; }\n%s", c.path("log"), script)
}

func (c *computer) removeProgram(name string) {
	c.t.Helper()
	if err := os.Remove(c.path("programs", name)); err != nil {
		c.t.Fatal(err)
	}
}

// addPackage makes a program available that the package manager installs with a package.
func (c *computer) addPackage(name, program, script string) {
	c.t.Helper()
	if err := os.MkdirAll(c.path("packages", name), 0o755); err != nil {
		c.t.Fatal(err)
	}
	writeProgram(c.t, c.path("packages", name, program), c.withLog(script))
}

func (c *computer) addPackageManager(name string) {
	c.t.Helper()
	c.addProgram(name, fmt.Sprintf(`log "%s $*"
for argument; do
  [ ! -d "%[2]s/$argument" ] || /usr/bin/cp "%[2]s/$argument"/* "%[3]s"
done`, name, c.path("packages"), c.path("programs")))
}

// curl returns a script that behaves like curl. The files from the internet are in the directory downloads.
func (c *computer) curl() string {
	return fmt.Sprintf(`for url; do :; done
while [ "$1" != --output ]; do shift; done
log "download $url"
exec /usr/bin/cp "%s/${url##*/}" "$2"`, c.path("downloads"))
}

// goCommand returns a script that behaves like the go command. The result of the compiler is the program that all other tests use.
func (c *computer) goCommand() string {
	path, err := exec.LookPath("pallium")
	if err == nil {
		path, err = filepath.EvalSymlinks(path) // /usr/local is another directory for the script.
	}
	if err != nil {
		c.t.Fatal(err)
	}
	return c.withLog(fmt.Sprintf(`[ "$1" != env ] || { echo go1.27.5; exit; }
log "CGO_ENABLED=$CGO_ENABLED go $1 $2 $3 ... $6 in ${PWD##*/}"
exec /usr/bin/cp %s "$5"`, path))
}

// publish puts archives with programs on the internet, and writes their checksums into dist/downloads.txt.
func (c *computer) publish(archives map[string]map[string]string) {
	c.t.Helper()
	table := "# program  architecture  checksum  URL\n"
	for program, files := range archives {
		var content bytes.Buffer
		compressed := gzip.NewWriter(&content)
		archive := tar.NewWriter(compressed)
		for name, text := range files {
			if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o700, Size: int64(len(text)), Uid: 1234, Gid: 1234}); err != nil {
				c.t.Fatal(err)
			}
			if _, err := archive.Write([]byte(text)); err != nil {
				c.t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			c.t.Fatal(err)
		}
		if err := compressed.Close(); err != nil {
			c.t.Fatal(err)
		}
		name := program + ".tar.gz"
		if program == "gvisor" { // The archive of gVisor has another format, which the standard library cannot write.
			name = "gvisor.tar.bz2"
			const script = "import bz2, gzip, sys; sys.stdout.buffer.write(bz2.compress(gzip.decompress(sys.stdin.buffer.read())))"
			got := runCommand(c.t, exec.Command("python3", "-I", "-c", script), content.String())
			content.Reset()
			content.WriteString(got.stdout)
		}
		c.write("downloads/"+name, content.String())
		table += fmt.Sprintf("%s  amd64  %x  https://example.org/%s\n", program, sha256.Sum256(content.Bytes()), name)
	}
	c.write("repository/dist/downloads.txt", table)
}

// restrictUserNamespaces makes the computer behave like Ubuntu, where only programs with an AppArmor profile can create user namespaces.
func (c *computer) restrictUserNamespaces() {
	c.t.Helper()
	c.write("restriction", "1\n")
	if err := os.Mkdir(c.path("etc/apparmor.d"), 0o755); err != nil {
		c.t.Fatal(err)
	}
	c.addProgram("apparmor_parser", `log "apparmor_parser $*"`)
}

// command returns a command that runs a program on the computer. The umask must not have an influence on the result.
func (c *computer) command(args ...string) *exec.Cmd {
	command := []string{"--mount", "sh", "-c", `umask 077 && mount --bind "$0/etc" /etc && mount --bind "$0/local" /usr/local || exit
[ ! -e "$0/restriction" ] || mount --bind "$0/restriction" /proc/sys/kernel/apparmor_restrict_unprivileged_userns || exit
exec "$@"`, c.directory}
	if c.account != nil {
		command = append(command, "setpriv", "--reuid="+c.account.Uid, "--regid="+c.account.Gid, "--clear-groups")
	}
	command = append(command, "env", "-i", "PATH="+c.path("programs")+":"+c.path("tools"), "HOME="+c.path("home"), "TMPDIR="+c.path("temporary"))
	cmd := exec.Command("unshare", append(command, args...)...)
	cmd.Dir = "/"
	return cmd
}

// install runs install.sh. Nothing temporary may remain.
func (c *computer) install(input string, args ...string) outcome {
	c.t.Helper()
	got := runCommand(c.t, c.command(append([]string{"sh", c.path("repository/install.sh")}, args...)...), input)
	c.expectNothingTemporary()
	return got
}

func (c *computer) expectNothingTemporary() {
	c.t.Helper()
	if entries, err := os.ReadDir(c.path("temporary")); err != nil || len(entries) > 0 {
		c.t.Errorf("there are still the temporary files %v (%v)", entries, err)
	}
}

// succeed is like install, but the script must not report a problem. It returns the output.
func (c *computer) succeed(args ...string) string {
	c.t.Helper()
	got := c.install("", args...)
	if got.status != 0 || got.stderr != "" {
		c.t.Fatalf("got %+v", got)
	}
	return got.stdout
}

// calls returns what the programs of the computer have done since the last call.
func (c *computer) calls() []string {
	c.t.Helper()
	log := readFile(c.t, c.path("log"))
	if err := os.Truncate(c.path("log"), 0); err != nil {
		c.t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(log, "\n"), "\n")
}

func (c *computer) expectCalls(want ...string) {
	c.t.Helper()
	if got := c.calls(); !slices.Equal(got, want) && !(len(want) == 0 && slices.Equal(got, []string{""})) {
		c.t.Errorf("the script has called %q, want %q", got, want)
	}
}

// expectFiles compares the files that the script has created with a list of their permissions and paths.
func (c *computer) expectFiles(want ...string) {
	c.t.Helper()
	var got []string
	for name, path := range map[string]string{"local": "/usr/local", "etc": "/etc", "home": "~"} {
		err := filepath.WalkDir(c.path(name), func(file string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || file == c.path("etc/os-release") {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			got = append(got, fmt.Sprintf("%v %s", info.Mode(), path+strings.TrimPrefix(file, c.path(name))))
			return nil
		})
		if err != nil {
			c.t.Fatal(err)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		c.t.Errorf("there are the files\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The files that the script installs.
var (
	palliumFiles = []string{
		"-rwxr-xr-x /usr/local/bin/pallium", "-rw-r--r-- /etc/bash_completion.d/pallium", "-rw------- /etc/pallium/profiles/tor.json",
	}
	gVisorFiles = []string{
		"-rwxr-xr-x /usr/local/lib/pallium/runsc", "-rwxr-xr-x /usr/local/lib/pallium/gvisor-bin/sentry",
		"-rwxr-xr-x /usr/local/lib/pallium/gvisor-bin/old", "-rw-r--r-- /usr/local/lib/pallium/gvisor.sha256",
	}
	allFiles = slices.Concat(palliumFiles, gVisorFiles)
)

const (
	gVisorDownload = "download https://example.org/gvisor.tar.bz2"
	goDownload     = "download https://example.org/go.tar.gz"
	compilation    = "CGO_ENABLED=0 go build -trimpath -ldflags=-s -w ... ./cmd/pallium in repository"
	noQEMU         = "Error: The integration tests need the program qemu-system-x86_64, but this distribution has no package with it.\n"
	newKernel      = "The kernel has been updated. Restart the system before you use pallium.\n"
)

// TestInstallScript runs install.sh on imaginary computers. TestInstallation runs it on real distributions, but needs the internet.
func TestInstallScript(t *testing.T) {
	t.Run("confirmation", testConfirmation)
	t.Run("noconfirm", testNoConfirm)
	t.Run("package_managers", testPackageManagers)
	t.Run("dependencies", testDependencies)
	t.Run("dependencies_only", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.succeed("--noconfirm", "--dependencies-only")
		c.expectCalls("apt-get update", "apt-get install -y tor", "apt-get install -y bzip2", gVisorDownload)
		c.expectFiles(gVisorFiles...)
	})
	t.Run("no_dependencies", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", c.goCommand())
		c.succeed("--noconfirm", "--no-dependencies")
		c.expectCalls(compilation)
		c.expectFiles(palliumFiles...)
	})
	t.Run("test_dependencies", testTestDependencies)
	t.Run("default_profile", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", c.goCommand())
		profile := c.path("etc/pallium/profiles/tor.json")
		c.succeed("--noconfirm", "--no-dependencies")
		if got := readFile(t, profile); got != readFile(t, "../../extra/profiles/tor.json") {
			t.Errorf("got the profile %q", got)
		}
		writeFile(t, profile, "changed by the user")
		c.succeed("--noconfirm", "--no-dependencies")
		if got := readFile(t, profile); got != "changed by the user" {
			t.Errorf("the script has overwritten the profile with %q", got)
		}
		for _, name := range []string{"tor.yml", "tor.yaml"} { // The user has converted it.
			if err := os.Rename(profile, c.path("etc/pallium/profiles", name)); err != nil {
				t.Fatal(err)
			}
			c.succeed("--noconfirm", "--no-dependencies")
			if _, err := os.Stat(c.path("etc/pallium/profiles/tor.json")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the script has installed another profile in addition to %s: %v", name, err)
			}
			profile = c.path("etc/pallium/profiles", name)
		}
	})
	t.Run("completion", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", c.goCommand())
		c.write("etc/bash_completion.d/pallium", "of a former version")
		c.succeed("--noconfirm", "--no-dependencies")
		if got := readFile(t, c.path("etc/bash_completion.d/pallium")); got != readFile(t, "../../extra/completions/bash/pallium") {
			t.Errorf("got the completion %q", got)
		}
	})
	t.Run("apparmor", testAppArmorInstallation)
	t.Run("removal", testRemoval)
	t.Run("python_version", testPythonVersion)
	t.Run("binary", testInstallBinary)
	t.Run("failures", testInstallationFailures)
}

// testConfirmation checks that the script asks before every step, and does nothing more after the first refusal.
func testConfirmation(t *testing.T) {
	steps := []struct {
		explanation string
		calls       []string // after the user has agreed
	}{
		{`Your system will be updated using "apt-get update".`, []string{"apt-get update"}},
		{`"tor" will be installed using "apt-get install -y tor".`, []string{"apt-get install -y tor"}},
		{"https://example.org/gvisor.tar.bz2 will be downloaded and extracted to /usr/local/lib/pallium.", nil},
		{`"bzip2" will be installed using "apt-get install -y bzip2".`, []string{"apt-get install -y bzip2", gVisorDownload}},
		{"Pallium will be compiled and installed as /usr/local/bin/pallium.", nil},
		{"https://example.org/go.tar.gz will be downloaded and extracted to ", []string{goDownload, compilation}},
	}
	for agreed := range len(steps) + 1 {
		c := newComputer(t, debian, "apt-get")
		input, calls := strings.Repeat("y\n", agreed), []string(nil)
		for _, step := range steps[:agreed] {
			calls = append(calls, step.calls...)
		}
		status := 0
		if agreed < len(steps) {
			input += "n\n"
			status = 1
		}
		got := c.install(input)
		output, asked := got.stdout, 0
		for asked < len(steps) {
			var found bool
			if _, output, found = strings.Cut(output, "\n"+steps[asked].explanation); !found {
				break
			}
			if _, output, found = strings.Cut(output, "\n"+question); !found {
				t.Errorf("the script does not ask %q after %q", question, steps[asked].explanation)
				break
			}
			output = "\n" + output // A user would have pressed the enter key.
			asked++
		}
		if got.status != status || got.stderr != "" || asked != min(agreed+1, len(steps)) || strings.Count(got.stdout, question) != asked {
			t.Errorf("after %d confirmations, the script has asked %d questions: %+v", agreed, asked, got)
		}
		c.expectCalls(calls...)
		switch agreed {
		case len(steps):
			c.expectFiles(allFiles...)
		case len(steps) - 1, len(steps) - 2:
			c.expectFiles(gVisorFiles...)
		default:
			c.expectFiles()
		}
	}

	t.Run("no input", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		if got := c.install(""); got.status != 1 || strings.Count(got.stdout, question) != 1 {
			t.Errorf("got %+v", got)
		}
		c.expectCalls()
	})
}

// testNoConfirm checks that the script needs no input with this option, and that it can run repeatedly.
func testNoConfirm(t *testing.T) {
	c := newComputer(t, debian, "apt-get")
	output := c.succeed("--noconfirm")
	for _, want := range []string{
		"\nYour system will be updated using \"apt-get update\".\n", "\nPallium has been installed as /usr/local/bin/pallium.\n",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("got %q, want %q", output, want)
		}
	}
	if strings.Contains(output, question) {
		t.Errorf("the script asks questions: %q", output)
	}
	c.expectCalls("apt-get update", "apt-get install -y tor", "apt-get install -y bzip2", gVisorDownload, goDownload, compilation)
	c.expectFiles(allFiles...)
	if got := runCommand(t, c.command("/usr/local/bin/pallium", "list"), ""); got.status != 0 || !strings.Contains(got.stdout, "tor") {
		t.Errorf("got %+v", got)
	}

	c.succeed("--noconfirm") // The dependencies exist now.
	c.expectCalls(goDownload, compilation)
	c.expectFiles(allFiles...)
}

// testPackageManagers checks which commands the script uses on various distributions.
func testPackageManagers(t *testing.T) {
	const epel = "https://dl.fedoraproject.org/pub/epel/epel-release-latest-10.noarch.rpm"
	for name, test := range map[string]struct {
		distribution string
		managers     []string
		want         []string
	}{
		"apk":     {alpine, []string{"apk"}, []string{"apk update", "apk add tor"}},
		"apt":     {debian, []string{"apt"}, []string{"apt update", "apt install -y tor"}},
		"apt-get": {debian, []string{"apt", "apt-get"}, []string{"apt-get update", "apt-get install -y tor"}},
		"dnf":     {fedora, []string{"dnf", "yum"}, []string{"dnf install -y tor"}},
		"yum":     {fedora, []string{"yum"}, []string{"yum install -y tor"}},
		"pacman":  {arch, []string{"pacman"}, []string{"pacman -Syu --noconfirm", "pacman -S --needed --noconfirm tor"}},
		"zypper":  {openSUSE, []string{"zypper"}, []string{"zypper -n refresh", "zypper -n install tor"}},
		// Tor is in an additional repository.
		"CentOS":  {centOS, []string{"dnf"}, []string{"dnf install -y epel-release", "dnf install -y tor"}},
		"Red Hat": {redHat, []string{"dnf"}, []string{"dnf install -y " + epel, "dnf install -y tor"}},
		// The package managers of other distributions can be installed, too.
		"several on Fedora":     {fedora, []string{"apt-get", "dnf", "pacman", "zypper"}, []string{"dnf install -y tor"}},
		"several on Arch Linux": {arch, []string{"apt-get", "dnf", "pacman", "zypper"}, []string{"pacman -Syu --noconfirm", "pacman -S --needed --noconfirm tor"}},
		"unknown distribution":  {"ID=unknown\n", []string{"apt-get"}, []string{"apt-get update", "apt-get install -y tor"}},
		"derived distribution":  {"ID=new\nID_LIKE=debian\n", []string{"apt-get", "zypper"}, []string{"apt-get update", "apt-get install -y tor"}},
	} {
		t.Run(name, func(t *testing.T) {
			c := newComputer(t, test.distribution, test.managers...)
			c.addProgram("rpm", `[ "$*" = "-E %{rhel}" ] && echo 10`)
			c.addProgram("runsc", "exit 0") // Only Tor is missing.
			output := c.succeed("--noconfirm", "--dependencies-only")
			manager, _, _ := strings.Cut(test.want[0], " ")
			if want := "\nDetected package manager: " + manager + "\n"; !strings.Contains(output, want) {
				t.Errorf("got %q, want %q", output, want)
			}
			c.expectCalls(test.want...)
		})
	}
	t.Run("none", func(t *testing.T) {
		const output = "Pallium Installation Script\nDetected package manager: none\n"
		c := newComputer(t, "")
		c.addProgram("go", c.goCommand())
		c.install("", "--noconfirm").expect(t, 1, output,
			"Error: Failed to determine package manager. Install the following yourself, and run the script again: tor\n")
		c.expectCalls()
		c.succeed("--noconfirm", "--no-dependencies") // It is not necessary for this.
		c.expectCalls(compilation)
		c.expectFiles(palliumFiles...)

		c.addProgram("tor", "exit 0")
		c.addProgram("runsc", "exit 0")
		c.install("", "--noconfirm", "--test-dependencies").expect(t, 1, output,
			"Error: Failed to determine package manager. Install the following yourself, and run the script again: qemu-system-x86_64 qemu-img\n")
		c.addProgram("qemu-system-x86_64", "exit 0")
		c.addProgram("qemu-img", "exit 0")
		c.succeed("--noconfirm", "--test-dependencies")
	})
	t.Run("new kernel", func(t *testing.T) { // On Arch Linux, the update deletes the modules of the one that is running.
		c := newComputer(t, arch, "pacman")
		c.addProgram("uname", `[ "$1" = -r ] && echo 1.2.3 || echo x86_64`)
		if output := c.succeed("--noconfirm", "--dependencies-only"); !strings.HasSuffix(output, "\n"+newKernel) {
			t.Errorf("got %q", output)
		}
	})
}

// testDependencies checks how the script installs Tor and gVisor.
func testDependencies(t *testing.T) {
	t.Run("installed", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("tor", "exit 0")
		c.addProgram("runsc", "exit 0")
		if output := c.succeed("--noconfirm", "--dependencies-only"); !strings.Contains(output, "\nPallium uses "+c.path("programs/runsc")+". ") {
			t.Errorf("the script does not mention that it has not installed gVisor: %q", output)
		}
		c.expectCalls()
		c.expectFiles()
	})
	t.Run("service", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("systemctl", `[ "$*" = "--quiet is-active tor" ]`)
		if output := c.succeed("--noconfirm", "--dependencies-only"); !strings.Contains(output, `You can stop it with "systemctl disable --now tor".`) {
			t.Errorf("the script does not mention the service: %q", output)
		}
	})
	t.Run("new version", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.succeed("--noconfirm", "--dependencies-only")
		c.publish(map[string]map[string]string{"gvisor": {"runsc": "release 2", "gvisor-bin/sentry": "sentry", "gvisor-bin/new": "new"}})
		c.addProgram("runsc", "exit 0") // Pallium does not use this one, because its own one takes precedence.
		c.calls()
		c.succeed("--noconfirm", "--dependencies-only")
		c.expectCalls(gVisorDownload)
		c.expectFiles(strings.Split(strings.ReplaceAll(strings.Join(gVisorFiles, "\n"), "gvisor-bin/old", "gvisor-bin/new"), "\n")...)
		if got := readFile(t, c.path("local/lib/pallium/runsc")); got != "release 2" {
			t.Errorf("got the program %q", got)
		}

		// If this is interrupted, pallium still uses its own version, which is incomplete.
		c.publish(map[string]map[string]string{"gvisor": {"runsc": "release 3", "gvisor-bin/sentry": "sentry"}})
		c.addProgram("mv", `"${0%/programs/*}/tools/${0##*/}" "$@"; kill -TERM "$PPID"`)
		if got := c.install("", "--noconfirm", "--dependencies-only"); got.status != 1 {
			t.Errorf("got %+v", got)
		}
		c.expectFiles("-rwxr-xr-x /usr/local/lib/pallium/runsc")
		c.removeProgram("mv")
		c.succeed("--noconfirm", "--dependencies-only")
		c.expectFiles(slices.DeleteFunc(slices.Clone(gVisorFiles), func(file string) bool { return strings.HasSuffix(file, "/old") })...)
	})
	t.Run("wrong checksum", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.succeed("--noconfirm", "--dependencies-only")
		c.publish(map[string]map[string]string{"gvisor": {"runsc": "release 2"}})
		c.write("downloads/gvisor.tar.bz2", "something else")
		got := c.install("", "--noconfirm", "--dependencies-only")
		if got.status != 1 || got.stderr != "Error: https://example.org/gvisor.tar.bz2 has an unexpected content.\n" {
			t.Errorf("got %+v", got)
		}
		c.expectFiles(gVisorFiles...) // of the former version
	})
	t.Run("other architecture", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("uname", "echo s390x")
		if output := c.succeed("--noconfirm", "--dependencies-only"); !strings.Contains(output, "gVisor does not support this architecture.\n") {
			t.Errorf("got %q", output)
		}
		c.expectCalls("apt-get update", "apt-get install -y tor")
	})
	t.Run("no download program", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.removeProgram("curl")
		c.succeed("--noconfirm", "--dependencies-only")
		c.expectCalls("apt-get update", "apt-get install -y tor", "apt-get install -y bzip2", "apt-get install -y curl", gVisorDownload)
	})
}

func testTestDependencies(t *testing.T) {
	goFiles := []string{
		"-rwx------ /usr/local/go/bin/go", "-rwx------ /usr/local/go/bin/gofmt", // as in the archive of the test
		"Lrwxrwxrwx /usr/local/bin/go", "Lrwxrwxrwx /usr/local/bin/gofmt",
	}
	for manager, test := range map[string]struct{ distribution, want string }{
		"apk":     {alpine, "apk add qemu-system-x86_64 qemu-img"},
		"apt-get": {debian, "apt-get install -y qemu-system-x86 qemu-utils"},
		"dnf":     {fedora, "dnf install -y qemu-system-x86-core qemu-img"},
		"pacman":  {arch, "pacman -S --needed --noconfirm qemu-system-x86 qemu-img"},
		"zypper":  {openSUSE, "zypper -n install qemu-x86 qemu-img"},
	} {
		c := newComputer(t, test.distribution, manager)
		c.succeed("--noconfirm", "--dependencies-only", "--test-dependencies")
		if got := c.calls(); got[0] != goDownload || !slices.Contains(got, test.want) {
			t.Errorf("the script has called %q, want %q and %q", got, goDownload, test.want)
		}
		c.expectFiles(slices.Concat(gVisorFiles, goFiles)...)
	}
	t.Run("interrupted", func(t *testing.T) { // while it installs Go
		for _, program := range []string{"tar", "mv", "ln"} {
			c := newComputer(t, debian, "apt-get")
			c.addProgram(program, `"${0%/programs/*}/tools/${0##*/}" "$@"; kill -TERM "$PPID"`)
			if got := c.install("", "--noconfirm", "--dependencies-only", "--test-dependencies"); got.status != 1 {
				t.Errorf("%s: got %+v", program, got)
			}
			if program == "tar" {
				c.expectFiles()
			}
			if entries, err := os.ReadDir(c.path("local")); err != nil || len(entries) > 2 || program == "tar" && len(entries) > 0 {
				t.Errorf("%s: there are the files %v (%v)", program, entries, err)
			}
			c.removeProgram(program)
			c.succeed("--noconfirm", "--dependencies-only", "--test-dependencies")
			c.expectFiles(slices.Concat(gVisorFiles, goFiles)...)
		}
	})
	t.Run("no package with QEMU", func(t *testing.T) {
		for _, distribution := range []string{centOS, redHat} {
			c := newComputer(t, distribution, "dnf")
			got := c.install("", "--noconfirm", "--test-dependencies")
			if got.status != 1 || got.stderr != noQEMU {
				t.Errorf("got %+v", got)
			}
			c.expectCalls()
			c.expectFiles()

			c.addProgram("qemu-system-x86_64", "exit 0") // The user has compiled it.
			c.addProgram("qemu-img", "exit 0")
			c.succeed("--noconfirm", "--no-dependencies", "--test-dependencies")
			c.expectCalls(goDownload, compilation)
		}
	})
	t.Run("old version of Go", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.write("local/go/VERSION", "go1.20")
		got := c.install("", "--noconfirm", "--test-dependencies")
		if got.status != 1 || !strings.HasPrefix(got.stderr, "Error: /usr/local/go contains an old version of Go.") {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("version of Go", func(t *testing.T) { // Without the variable, Go would download another version into the home directory for this.
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", `if [ "$1" = env ]; then log "GOTOOLCHAIN=$GOTOOLCHAIN"; fi
`+c.goCommand())
		c.succeed("--noconfirm", "--no-dependencies")
		c.expectCalls("GOTOOLCHAIN=local", compilation)
	})
}

// documentedAppArmorProfile returns the profile in the README, and the command that loads it.
func documentedAppArmorProfile(t *testing.T) (profile, command string) {
	t.Helper()
	const name = "/etc/apparmor.d/pallium"
	match := regexp.MustCompile("(?s)`" + name + "`.*?\n```\n(.*?)```\n.*?\n```shell\n(sudo .*?" + name + ")\n```\n").
		FindStringSubmatch(readFile(t, "../../README.md"))
	if match == nil {
		t.Fatal("the README does not explain how to create the AppArmor profile")
	}
	return match[1], match[2]
}

// testAppArmorInstallation checks that the script creates the profile that the README recommends, but only where it is necessary.
func testAppArmorInstallation(t *testing.T) {
	const explanation = "The AppArmor profile /etc/apparmor.d/pallium will be created, "
	want, command := documentedAppArmorProfile(t)
	t.Run("restricted", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", c.goCommand())
		c.restrictUserNamespaces()
		if got := c.install("y\n", "--no-dependencies"); got.status != 1 || !strings.Contains(got.stdout, "\n"+explanation) ||
			!strings.HasSuffix(got.stdout, "\n"+question) {
			t.Errorf("got %+v", got)
		}
		c.expectCalls(compilation)
		c.expectFiles(palliumFiles...)

		if output := c.succeed("--noconfirm", "--no-dependencies"); !strings.Contains(output, "\n"+explanation) {
			t.Errorf("got %q", output)
		}
		c.expectCalls(compilation, strings.TrimPrefix(command, "sudo "))
		profile := c.path("etc/apparmor.d/pallium")
		if got := readFile(t, profile); got != want {
			t.Errorf("got the profile %q, want %q", got, want)
		}

		writeFile(t, profile, "changed by the user")
		c.succeed("--noconfirm", "--no-dependencies")
		c.expectCalls(compilation)
		if got := readFile(t, profile); got != "changed by the user" {
			t.Errorf("the script has overwritten the profile with %q", got)
		}
	})
	t.Run("failure", func(t *testing.T) { // The next attempt must create the profile again.
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", c.goCommand())
		c.restrictUserNamespaces()
		c.addProgram("apparmor_parser", "echo problem >&2; exit 3")
		if got := c.install("", "--noconfirm", "--no-dependencies"); got.status != 3 || got.stderr != "problem\n" {
			t.Errorf("got %+v", got)
		}
		c.expectFiles(palliumFiles...)
	})
	t.Run("not restricted", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", c.goCommand())
		c.restrictUserNamespaces()
		c.write("restriction", "0\n")
		c.succeed("--noconfirm", "--no-dependencies")
		c.expectCalls(compilation)
		c.expectFiles(palliumFiles...)
	})
}

// testRemoval checks that the command in the README removes everything that the script has installed, except for the profile.
func testRemoval(t *testing.T) {
	match := regexp.MustCompile(`\n\x60\x60\x60shell\nsudo (rm -rf .*)\n`).FindStringSubmatch(readFile(t, "../../README.md"))
	if match == nil {
		t.Fatal("the README does not explain how to remove pallium")
	}
	c := newComputer(t, debian, "apt-get")
	c.restrictUserNamespaces()
	c.succeed("--noconfirm")
	if _, err := os.Stat(c.path("etc/apparmor.d/pallium")); err != nil {
		t.Error(err)
	}
	runCommand(t, c.command("/bin/sh", "-c", match[1]), "").expect(t, 0, "", "")
	c.expectFiles("-rw------- /etc/pallium/profiles/tor.json")
}

// testPythonVersion checks that the new program remains when the former version of pallium has been removed.
func testPythonVersion(t *testing.T) {
	// install lets pip remove the former version. Its packages are in this directory.
	addPip := func(c *computer, directory, program string) {
		c.addProgram("python3", fmt.Sprintf(`case "$*" in
  "-m pip show pallium-sandbox")
    [ -e %[2]s ] || exit 1
    printf 'Name: pallium-sandbox\nLocation: %[1]s\nRequires: jsonschema\n' ;;
  "-m pip uninstall --yes pallium-sandbox")
    log "pip uninstall"
    exec /usr/bin/rm %[2]s ;;
esac`, directory, program))
	}
	const explanation = "\nThe Python version of pallium will be removed using \"python3 -m pip uninstall pallium-sandbox\".\n"
	t.Run("root", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", c.goCommand())
		c.write("local/bin/pallium", "#!/usr/bin/python3\n")
		addPip(c, "/usr/local", "/usr/local/bin/pallium")
		if got := c.install("y\ny\n", "--no-dependencies"); got.status != 0 || !strings.Contains(got.stdout, explanation) {
			t.Errorf("got %+v", got)
		}
		c.expectCalls(compilation, "pip uninstall")
		c.expectFiles(palliumFiles...)
		if got := readFile(t, c.path("local/bin/pallium")); strings.HasPrefix(got, "#!") {
			t.Error("the former version still exists")
		}
	})
	const formerProgram, newProgram = "-rwxr-xr-x /usr/local/bin/pallium", "-rwxr-xr-x ~/.local/bin/pallium"
	t.Run("tester", func(t *testing.T) {
		c := newComputer(t, debian)
		c.account = testerAccount(t)
		publishRelease(c, "pallium-x86_64-bundle-linux", "#!/bin/sh\n")
		writeProgram(t, c.path("local/bin/pallium"), "#!/usr/bin/python3\n")
		addPip(c, "/usr/local", "/usr/local/bin/pallium")
		output := c.succeed("--binary") // It cannot remove the version of root.
		if !strings.Contains(output, "\nThe Python version of pallium remains in /usr/local, because only root can remove it.\n") {
			t.Errorf("got %q", output)
		}
		c.expectFiles(formerProgram, newProgram)
	})
}

// publishRelease puts a file of a release on the internet.
func publishRelease(c *computer, name, program string) {
	c.t.Helper()
	c.write("downloads/"+name, program)
	c.write("downloads/SHA256SUMS", fmt.Sprintf("%x  pallium-other-linux\n%x  %s\n", sha256.Sum256(nil), sha256.Sum256([]byte(program)), name))
}

// testInstallBinary checks the option --binary.
func testInstallBinary(t *testing.T) {
	const url = "https://github.com/blechschmidt/pallium/releases/latest/download/"
	program := readFile(t, thisMachine.shell(t, "command -v pallium"))
	const bundle = "pallium-x86_64-bundle-linux"

	t.Run("root", func(t *testing.T) {
		c := newComputer(t, debian) // It does not need a package manager.
		publishRelease(c, bundle, program)
		c.restrictUserNamespaces()
		output := c.succeed("--binary") // It must not ask, because nobody sees the question.
		want := "Pallium Installation Script\nPallium has been installed as /usr/local/bin/pallium.\nThis directory is not in your PATH.\n" +
			"The AppArmor profile /etc/apparmor.d/pallium will be created, "
		if !strings.HasPrefix(output, want) || strings.Contains(output, question) {
			t.Errorf("got %q, want %q", output, want)
		}
		c.expectCalls("download "+url+bundle, "download "+url+"SHA256SUMS", "apparmor_parser --replace /etc/apparmor.d/pallium")
		c.expectFiles("-rwxr-xr-x /usr/local/bin/pallium", "-rw-r--r-- /etc/apparmor.d/pallium")
	})
	t.Run("tester", func(t *testing.T) {
		c := newComputer(t, debian)
		c.account = testerAccount(t)
		publishRelease(c, bundle, program)
		c.succeed("--binary")
		c.expectFiles("-rwxr-xr-x ~/.local/bin/pallium")
		runCommand(t, c.command(c.path("home/.local/bin/pallium"), "exec", "--one-shot", "{}", "true"), "")

		t.Run("wrong checksum", func(t *testing.T) {
			c.write("downloads/"+bundle, "#!/bin/sh\n")
			got := c.install("", "--binary")
			if got.status != 1 || got.stderr != "Error: "+url+bundle+" does not match its checksum.\n" {
				t.Errorf("got %+v", got)
			}
			if readFile(t, c.path("home/.local/bin/pallium")) != program {
				t.Error("the installed program has changed")
			}
		})
	})
	t.Run("terminal", func(t *testing.T) {
		// The script comes from a pipe, as in "curl ... | sh -s -- --binary". The answers are typed into the terminal.
		c := newComputer(t, debian)
		c.account = testerAccount(t)
		publishRelease(c, bundle, program)
		script, err := os.Open("../../install.sh")
		if err != nil {
			t.Fatal(err)
		}
		defer script.Close()
		u := newTerminalUser(t, terminal.Size{Columns: 80, Rows: 24})
		if err := u.terminal.Chown(int(lookupTester(t).Uid), -1); err != nil { // The script opens it again.
			t.Fatal(err)
		}
		cmd := c.command("sh", "-s", "--", "--binary")
		u.use(cmd)
		cmd.Stdin, cmd.SysProcAttr.Ctty = script, 1
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		u.expect("Installation directory [Default: " + c.path("home/.local/bin") + "]: ")
		u.enter("~/programs\n")
		u.expect("Pallium has been installed as " + c.path("home/programs/pallium") + ".")
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
		c.expectNothingTemporary()
		c.expectFiles("-rwxr-xr-x ~/programs/pallium")
	})
	t.Run("wget", func(t *testing.T) {
		c := newComputer(t, debian)
		publishRelease(c, bundle, "#!/bin/sh\n")
		c.removeProgram("curl")
		c.install("", "--binary").expect(t, 1, "Pallium Installation Script\n", "Error: curl or wget are required. Aborting.\n")
		c.addProgram("wget", fmt.Sprintf(`[ "$1 $2" = "-q -O" ] && /usr/bin/cp "%s/${4##*/}" "$3"`, c.path("downloads")))
		c.succeed("--binary")
		c.expectFiles("-rwxr-xr-x /usr/local/bin/pallium")
	})
	t.Run("architectures", func(t *testing.T) {
		for machine, name := range map[string]string{
			"aarch64": "pallium-aarch64-bundle-linux", "armv7l": "pallium-armv7l-linux", "i686": "pallium-i386-linux",
			"ppc64le": "pallium-ppc64le-linux", "riscv64": "pallium-riscv64-linux", "s390x": "pallium-s390x-linux",
		} {
			c := newComputer(t, debian)
			c.addProgram("uname", "echo "+machine)
			publishRelease(c, name, "#!/bin/sh\n")
			output := c.succeed("--binary")
			c.expectCalls("download "+url+name, "download "+url+"SHA256SUMS")
			if strings.Contains(output, "the release does not contain Tor") == strings.Contains(name, "bundle") {
				t.Errorf("%s: got %q", machine, output)
			}
		}
		c := newComputer(t, debian)
		c.addProgram("uname", "echo sparc64")
		c.install("", "--binary").expect(t, 1, "Pallium Installation Script\n", "Error: There is no release for this architecture: sparc64\n")
	})
	t.Run("no release", func(t *testing.T) {
		c := newComputer(t, debian)
		if got := c.install("", "--binary"); got.status != 1 || !strings.HasSuffix(got.stderr, "\nError: "+url+bundle+" cannot be downloaded.\n") {
			t.Errorf("got %+v", got)
		}
		c.expectFiles()
	})
}

func testInstallationFailures(t *testing.T) {
	t.Run("not root", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.account = testerAccount(t)
		c.install("", "--noconfirm").expect(t, 1, "Pallium Installation Script\n", "Error: You must be root.\n")
	})
	t.Run("unknown option", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.install("", "--no-confirm").expect(t, 1, "", "Error: Unknown option: --no-confirm. The option --help shows all of them.\n")
	})
	t.Run("contradiction", func(t *testing.T) {
		for option, explanation := range map[string]string{
			"--dependencies-only": "The option --binary installs pallium, so it cannot be combined with --dependencies-only.",
			"--test-dependencies": "The option --binary cannot be combined with --test-dependencies.",
		} {
			c := newComputer(t, debian, "apt-get")
			c.install("", "--binary", option).expect(t, 1, "Pallium Installation Script\n", "Error: "+explanation+"\n")
			c.expectCalls()
		}
	})
	t.Run("help", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		output := c.succeed("--help")
		// Every option that the script accepts must be in this text and in the README.
		readme := readFile(t, "../../README.md")
		options := regexp.MustCompile(`(?m)^    (--[a-z-]+)\)`).FindAllStringSubmatch(readFile(t, "../../install.sh"), -1)
		if len(options) < 5 {
			t.Errorf("got only the options %q", options)
		}
		for _, option := range options {
			if !strings.Contains(output, "\n  "+option[1]+" ") || option[1] != "--help" && !strings.Contains(readme, "\n| `"+option[1]+"`") {
				t.Errorf("the option %s has no explanation", option[1])
			}
		}
	})
	t.Run("broken program", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.write("local/bin/pallium", "former version")
		c.addProgram("go", `[ "$1" != env ] || { echo go1.27.5; exit; }
printf '#!/bin/sh\nexit 1\n' > "$5"`)
		got := c.install("", "--noconfirm", "--no-dependencies")
		if got.status != 1 || got.stderr != "Error: Pallium does not run on this system.\n" {
			t.Errorf("got %+v", got)
		}
		c.expectFiles("-rw-r--r-- /usr/local/bin/pallium")
	})
	t.Run("failed command", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("apt-get", `log "apt-get $*"; echo "no connection" >&2; exit 100`)
		if got := c.install("", "--noconfirm"); got.status != 100 || got.stderr != "no connection\n" {
			t.Errorf("got %+v", got)
		}
		c.expectCalls("apt-get update")
	})
	t.Run("interrupted", func(t *testing.T) {
		c := newComputer(t, debian, "apt-get")
		c.addProgram("go", `[ "$1" != env ] || { echo go1.27.5; exit; }
echo incomplete > "$5"
kill -TERM "$PPID"`)
		if got := c.install("", "--noconfirm", "--no-dependencies"); got.status != 1 {
			t.Errorf("got %+v", got)
		}
		c.expectFiles()
	})
}
