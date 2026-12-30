package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/reexec"
)

const snapshotRole = "test-snapshot"

// The categories of a snapshot.
const (
	processes  = "process"
	namespaces = "namespace"
	mounts     = "mount"
	interfaces = "interface"
	files      = "file"
)

// snapshot contains everything that a session can leave behind on the system, by category.
type snapshot map[string][]string

func init() {
	reexec.Register(snapshotRole, func(args []string) int {
		content, err := collectSnapshot(args[0], args[1:])
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(content)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 1
		}
		return 0
	})
}

// takeSnapshot examines the system. It includes the files in the given directories.
func takeSnapshot(t *testing.T, directories ...string) snapshot {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{executable, "internal", snapshotRole, strconv.Itoa(os.Getpid())}, directories...)
	if os.Getuid() != 0 {
		// Without root privileges, the namespaces and files of other processes would be invisible.
		args = append([]string{"sudo", "--non-interactive"}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("cannot examine the system: %v\n%s", err, &stderr)
	}
	var result snapshot
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

// remains lists what exists now, but did not at the time of the snapshot, except for the given categories.
func (s snapshot) remains(t *testing.T, directories []string, except ...string) error {
	t.Helper()
	after := takeSnapshot(t, directories...)
	var remains []string
	for _, category := range slices.Sorted(maps.Keys(after)) {
		if slices.Contains(except, category) {
			continue
		}
		for _, entry := range after[category] {
			if !slices.Contains(s[category], entry) {
				remains = append(remains, category+" "+entry)
			}
		}
	}
	if len(remains) > 0 {
		return fmt.Errorf("the session has left something behind:\n%s", strings.Join(remains, "\n"))
	}
	return nil
}

// collectSnapshot runs as root in a process of its own. It considers all processes of the systemd service in which the
// test runs. A process cannot leave its service.
func collectSnapshot(test string, directories []string) (snapshot, error) {
	pids, err := processesOfService(test)
	if err != nil {
		return nil, err
	}
	found := make(map[string]map[string]bool)
	add := func(category, entry string) {
		if found[category] == nil {
			found[category] = make(map[string]bool)
		}
		found[category][entry] = true
	}
	for _, pid := range pids {
		directory := filepath.Join("/proc", pid)
		commandLine, err := os.ReadFile(filepath.Join(directory, "cmdline"))
		if err != nil {
			continue // The process has ended.
		}
		add(processes, pid+" "+strings.ReplaceAll(strings.TrimRight(string(commandLine), "\x00"), "\x00", " "))
		// Threads can have namespaces of their own, and an open file keeps a namespace alive.
		for _, pattern := range []string{"task/*/ns/*", "fd/*"} {
			paths, err := filepath.Glob(filepath.Join(directory, pattern))
			if err != nil {
				return nil, err
			}
			for _, path := range paths {
				if target, err := os.Readlink(path); err == nil && namespaceLink.MatchString(target) {
					add(namespaces, target)
				}
			}
		}
	}

	mountInfo, err := os.ReadFile("/proc/1/mountinfo")
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(mountInfo)) {
		// The first two fields are numbers that say nothing. A namespace that is mounted to a file has the type nsfs.
		add(mounts, strings.Join(strings.Fields(line)[2:], " "))
	}

	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, link := range links {
		add(interfaces, link.Name)
	}

	for _, directory := range directories {
		err := filepath.WalkDir(directory, func(path string, _ fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) && path != directory {
				return nil // A session that ends has just removed it.
			}
			add(files, path)
			return err
		})
		if err != nil {
			return nil, err
		}
	}

	result := make(snapshot)
	for category, entries := range found {
		result[category] = slices.Sorted(maps.Keys(entries))
	}
	return result, nil
}

// namespaceLink matches the targets of links in /proc that lead to a namespace, but not those of sockets and pipes.
var namespaceLink = regexp.MustCompile(`^(cgroup|ipc|mnt|net|pid|time|user|uts):\[\d+\]$`)

// processesOfService returns the processes that belong to the same service as the given one, except for the current one
// and those that have started it.
func processesOfService(member string) ([]string, error) {
	own := make(map[string]bool)
	for pid := strconv.Itoa(os.Getpid()); pid != member; {
		own[pid] = true
		parent, err := parentOf(pid)
		if err != nil {
			return nil, err
		}
		if parent == "0" {
			return nil, fmt.Errorf("process %s has not started this one", member)
		}
		pid = parent
	}
	group, err := os.ReadFile(filepath.Join("/proc", member, "cgroup"))
	if err != nil {
		return nil, err
	}
	path := strings.TrimPrefix(strings.TrimSpace(string(group)), "0::")
	content, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", path, "cgroup.procs"))
	if err != nil {
		return nil, err
	}
	pids := strings.Fields(string(content))
	if !slices.Contains(pids, member) {
		return nil, fmt.Errorf("the service %s does not contain process %s", path, member)
	}
	return slices.DeleteFunc(pids, func(pid string) bool { return own[pid] }), nil
}

// isDescendant says whether a process has been started by the given one, directly or indirectly.
func isDescendant(pid string, ancestor int) bool {
	for err := error(nil); err == nil; pid, err = parentOf(pid) {
		if pid == strconv.Itoa(ancestor) {
			return true
		}
	}
	return false
}

func parentOf(pid string) (string, error) {
	file, err := os.Open(filepath.Join("/proc", pid, "status"))
	if err != nil {
		return "", err
	}
	defer file.Close()
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		if parent, ok := strings.CutPrefix(lines.Text(), "PPid:"); ok {
			return strings.TrimSpace(parent), nil
		}
	}
	return "", fmt.Errorf("process %s has no parent (%v)", pid, lines.Err())
}

// TestSnapshot checks that a snapshot contains what the tests for leaks look for.
func TestSnapshot(t *testing.T) {
	directory := runtimeDirectory(t)
	before := takeSnapshot(t, directory)
	if err := before.remains(t, []string{directory}); err != nil {
		t.Errorf("without any change: %v", err)
	}

	// Another process group and session, as a daemon would have
	child := exec.Command("setsid", "sleep", "1000")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	mountPoint := filepath.Join(directory, "mount-point")
	if err := os.Mkdir(mountPoint, 0o700); err != nil {
		t.Fatal(err)
	}
	// Only the open file keeps the namespace alive. The program in it ends immediately.
	pipe, end, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	defer end.Close()
	namespace := openNetworkNamespace(t)
	defer namespace.Close()
	privilegedCommand(t, "mount", "-t", "tmpfs", "pallium-test", mountPoint)
	defer privilegedCommand(t, "umount", mountPoint)
	const link = "pmtest0"
	privilegedCommand(t, "ip", "link", "add", link, "type", "dummy")
	defer privilegedCommand(t, "ip", "link", "delete", link)

	target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", namespace.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, func() error { // The program setsid starts sleep after a while.
		err := before.remains(t, []string{directory})
		if err == nil {
			return errors.New("the snapshot does not contain any changes")
		}
		for _, want := range []string{
			fmt.Sprintf("%s %d sleep 1000\n", processes, child.Process.Pid), namespaces + " " + target,
			mountPoint + " rw", interfaces + " " + link, files + " " + mountPoint,
		} {
			if !strings.Contains(err.Error()+"\n", want) {
				return fmt.Errorf("the snapshot does not contain %q: %w", want, err)
			}
		}
		if strings.Contains(err.Error(), "pipe:") {
			return fmt.Errorf("a pipe is not a namespace: %w", err)
		}
		return nil
	})
}

// openNetworkNamespace creates a network namespace that no process uses.
func openNetworkNamespace(t *testing.T) *os.File {
	t.Helper()
	cmd := exec.Command("unshare", "--user", "--net", "cat")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer input.Close()
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/proc/%d/ns/net", cmd.Process.Pid)
	eventually(t, func() error {
		if current, err := os.Readlink(path); err != nil || current == own {
			return fmt.Errorf("the process has not entered another namespace (%v)", err)
		}
		return nil
	})
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// privilegedCommand runs a command with root privileges on the system.
func privilegedCommand(t *testing.T, args ...string) {
	t.Helper()
	if os.Getuid() != 0 {
		args = append([]string{"sudo", "--non-interactive"}, args...)
	}
	if out, err := exec.CommandContext(t.Context(), args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// leakCheck compares the state of the system before and after a session.
type leakCheck struct {
	t           *testing.T
	before      snapshot
	directories []string
}

func newLeakCheck(t *testing.T, directories ...string) *leakCheck {
	t.Helper()
	return &leakCheck{t, takeSnapshot(t, directories...), directories}
}

// nothingRemains fails if the session, which has ended, has left something behind. The kernel removes network interfaces
// in the background, so they can exist a bit longer.
func (c *leakCheck) nothingRemains() {
	c.t.Helper()
	if err := c.before.remains(c.t, c.directories, interfaces); err != nil {
		c.t.Error(err)
	}
	c.nothingRemainsSoon()
}

// nothingRemainsSoon gives a session some time to end. The given categories are ignored.
func (c *leakCheck) nothingRemainsSoon(except ...string) {
	c.t.Helper()
	start := time.Now()
	eventually(c.t, func() error { return c.before.remains(c.t, c.directories, except...) })
	c.t.Logf("Nothing is left after %v", time.Since(start).Round(time.Millisecond))
}
