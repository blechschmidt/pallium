package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// namespaceOf returns the identity of a namespace. The process can also be self or thread-self.
func namespaceOf(process any, kind string) (string, error) {
	return os.Readlink(fmt.Sprintf("/proc/%v/ns/%s", process, kind))
}

// TestNamespaces checks that a set of namespaces is separate from the system and from other sets.
func TestNamespaces(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	hostName, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	set := createSet(t, netns.Config{Hostname: "pallium-test"})
	other := createSet(t, netns.Config{})

	t.Run("separate", func(t *testing.T) {
		kinds := []string{"ipc", "mnt", "net", "pid", "uts"}
		if !privileged() {
			kinds = append(kinds, "user")
		}
		for _, kind := range kinds {
			found := make(map[string]bool)
			for _, process := range []any{"self", set.PID(), other.PID()} {
				namespace, err := namespaceOf(process, kind)
				if err != nil {
					t.Fatal(err)
				}
				found[namespace] = true
			}
			if len(found) != 3 {
				t.Errorf("%s: got %v, want three different namespaces", kind, found)
			}
		}
	})

	t.Run("processes", func(t *testing.T) {
		// Only the init process and the shell itself exist.
		if out := shell(t, set.Start, `echo /proc/[0-9]*; echo "/proc/1 /proc/$$"`); len(strings.Split(out, "\n")) != 2 ||
			strings.Split(out, "\n")[0] != strings.Split(out, "\n")[1] {
			t.Errorf("got the processes %s", out)
		}
	})

	t.Run("programs", func(t *testing.T) {
		expect := func(want int) {
			t.Helper()
			eventually(t, func() error {
				programs, err := set.Programs()
				if err != nil || len(programs) != want {
					return fmt.Errorf("got the programs %v (%v), want %d", programs, err, want)
				}
				for _, pid := range programs {
					if name, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err != nil || string(name) != "sleep\n" {
						return fmt.Errorf("one of the programs is %q (%v)", name, err)
					}
				}
				return nil
			})
		}
		expect(0)
		var processes []*netns.Process
		for _, program := range []netns.Program{
			{Args: []string{"sleep", "1140"}},
			{Args: []string{"sh", "-c", "sleep 1141 & exec sleep 1142"}, User: originalUser(t)},
		} {
			process, err := set.Start(t.Context(), program)
			if err != nil {
				t.Fatal(err)
			}
			defer process.Close()
			processes = append(processes, process)
		}
		expect(3)
		for i, want := range []int{2, 0} {
			processes[i].Close()
			expect(want)
		}
	})

	t.Run("host name", func(t *testing.T) {
		if got := shell(t, set.Start, "hostname"); got != "pallium-test" {
			t.Errorf("got the name %q in the first set", got)
		}
		if got := shell(t, other.Start, "hostname; hostname changed; hostname"); got != hostName+"\nchanged" {
			t.Errorf("got the names %q in the second set", got)
		}
		if got, err := os.Hostname(); err != nil || got != hostName {
			t.Errorf("the name of the system is now %q (%v), want %q", got, err, hostName)
		}
	})

	t.Run("loopback", func(t *testing.T) {
		links := strings.Split(shell(t, set.Start, "ip -brief link"), "\n")
		if len(links) != 1 || !strings.HasPrefix(links[0], "lo ") || !strings.Contains(links[0], ",UP") {
			t.Errorf("got the interfaces %q, want only an active loopback interface", links)
		}
		shell(t, set.Start, "ping -c 1 -W 10 127.0.0.1")
	})

	t.Run("signals", func(t *testing.T) {
		// A program must not be able to end the whole set by accident. The kernel protects the init process only from the
		// signals that it does not handle.
		script := `for signal in $(seq 1 64); do env kill -"$signal" 1 || true; done; sleep 0.5; test -d /proc/1/ns`
		if out, status := run(t, set.Start, netns.Program{Args: []string{"sh", "-c", script}}); status != 0 {
			t.Errorf("got the status %d: %s", status, out)
		}
		shell(t, set.Start, "true")
	})

	t.Run("ended", func(t *testing.T) {
		short := createSet(t, netns.Config{})
		init := short.PID()
		if err := short.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(fmt.Sprint("/proc/", init)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the init process still exists (%v)", err)
		}
		if process, err := short.Start(t.Context(), netns.Program{Args: []string{"true"}}); err == nil {
			process.Close()
			t.Error("a program could be started after the end")
		}
		if err := short.Do(func() error { return nil }); err == nil {
			t.Error("the network can still be used after the end")
		}
		if programs, err := short.Programs(); len(programs) > 0 || err != nil {
			t.Errorf("got the programs %v (%v) after the end", programs, err)
		}
	})
}

// TestNetworkAccess uses the networks of two sets from the process that has created them.
func TestNetworkAccess(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	sets := []*netns.Namespace{createSet(t, netns.Config{}), createSet(t, netns.Config{})}
	own, err := namespaceOf("self", "net")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("threads", func(t *testing.T) {
		var group sync.WaitGroup
		for i := range 100 {
			set := sets[i%2]
			group.Go(func() {
				want, err := namespaceOf(set.PID(), "net")
				if err != nil {
					t.Error(err)
					return
				}
				err = set.Do(func() error {
					if got, err := namespaceOf("thread-self", "net"); err != nil || got != want {
						return fmt.Errorf("the thread is in %s (%v), want %s", got, err, want)
					}
					return nil
				})
				if err != nil {
					t.Error(err)
				}
				if got, err := namespaceOf("thread-self", "net"); err != nil || got != own {
					t.Errorf("another thread is in %s (%v), want %s", got, err, own)
				}
			})
		}
		group.Wait()
		eventually(t, func() error { // The threads end shortly after the functions.
			links, err := filepath.Glob("/proc/self/task/*/ns/net")
			if err != nil {
				return err
			}
			for _, link := range links {
				if namespace, err := os.Readlink(link); err == nil && namespace != own {
					return fmt.Errorf("a thread has remained in %s", namespace)
				}
			}
			return nil
		})
	})

	t.Run("kernel parameters", func(t *testing.T) {
		const name = "net/ipv4/ip_forward"
		before, err := sysutil.ReadSysctl(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := sets[0].Do(func() error { return sysutil.WriteSysctl(name, "1") }); err != nil {
			t.Fatal(err)
		}
		for i, want := range []string{"1", "0"} {
			if got := shell(t, sets[i].Start, "cat /proc/sys/"+name); got != want {
				t.Errorf("got %s=%s in set %d, want %s", name, got, i, want)
			}
		}
		if after, err := sysutil.ReadSysctl(name); err != nil || after != before {
			t.Errorf("the parameter of the system has changed from %s to %s (%v)", before, after, err)
		}
	})

	t.Run("sockets", func(t *testing.T) {
		if err := connectSets(sets[0], sets[1]); err != nil {
			t.Fatal(err)
		}
		var listener net.Listener
		err := sets[1].Do(func() (err error) {
			listener, err = net.Listen("tcp", net.JoinHostPort(secondAddress, "7"))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			if conn, err := listener.Accept(); err == nil {
				fmt.Fprint(conn, greeting)
				conn.Close()
			}
		}()
		var conn net.Conn
		err = sets[0].Do(func() (err error) {
			conn, err = net.Dial("tcp", net.JoinHostPort(secondAddress, "7"))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if got, err := io.ReadAll(conn); err != nil || string(got) != greeting {
			t.Errorf("got %q (%v), want %q", got, err, greeting)
		}
		if conn, err := net.Dial("tcp", net.JoinHostPort(secondAddress, "7")); err == nil {
			conn.Close()
			t.Error("the server can be reached from the network of the system")
		}
	})
}

// mountsOfSystem returns the mounts in the mount namespace of the current process.
func mountsOfSystem(t *testing.T) string {
	t.Helper()
	content, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func checkFile(t *testing.T, path, want string) {
	t.Helper()
	if content, err := os.ReadFile(path); err != nil || string(content) != want {
		t.Errorf("%s contains %q (%v), want %q", path, content, err, want)
	}
}

// expectOutput runs a script as root in a set of namespaces and compares its output.
func expectOutput(t *testing.T, start starter, script, want string) {
	t.Helper()
	if got := shell(t, start, script); got != want {
		t.Errorf("the script %q has written %q, want %q", script, got, want)
	}
}

func TestMounts(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	before := mountsOfSystem(t)
	directory, runtime := t.TempDir(), runtimeDirectory(t)
	writeFile(t, directory+"/source/file", "content")
	writeFile(t, directory+"/single", "single file")
	writeFile(t, runtime+"/session/shared", "shared")
	set := createSet(t, netns.Config{
		RuntimeDir: runtime,
		Mounts: []netns.Mount{
			{Target: "/mnt", Type: "tmpfs", Flags: unix.MS_NOEXEC | unix.MS_NOSUID, Options: map[string]string{"size": "1m", "mode": "0711"}},
			{Source: directory + "/source", Target: "/mnt/new/directory"},
			{Source: directory + "/single", Target: "/mnt/new/file"},
			{Source: "/dev/null", Target: "/mnt/null"},
			{Source: "/", Target: "/mnt/root"},
			// The next two mounts hide the sources of others.
			{Source: "scratch", Target: directory, Type: "tmpfs"},
			{Source: directory + "/source", Target: "/mnt/hidden"},
			{Source: runtime + "/session", Target: "/mnt/session", Original: true},
			{Source: "new/file", Target: "/mnt/links/file", Link: true},
			{Source: "/mnt/new", Target: "/mnt/linked", Link: true},
			{Source: directory + "/single", Target: "/mnt/linked/through"},
		},
	})

	t.Run("bind", func(t *testing.T) {
		expectOutput(t, set.Start, "cat /mnt/new/directory/file /mnt/new/file /mnt/null", "contentsingle file")
		shell(t, set.Start, "echo changed > /mnt/new/directory/file; echo new > /mnt/new/directory/new")
		checkFile(t, directory+"/source/file", "changed\n")
		checkFile(t, directory+"/source/new", "new\n")
	})
	t.Run("recursive", func(t *testing.T) {
		expectOutput(t, set.Start, "stat --file-system --format %T /mnt/root/dev", "tmpfs")
		shell(t, set.Start, "echo x > /mnt/root/dev/null")
	})
	t.Run("tmpfs", func(t *testing.T) {
		expectOutput(t, set.Start, "stat --file-system --format %T /mnt; stat --format %a /mnt; df --output=size -k /mnt | tail -n 1 | tr -d ' '",
			"tmpfs\n711\n1024")
		if out, status := run(t, set.Start, netns.Program{Args: []string{"sh", "-c", "cp /bin/true /mnt/program && /mnt/program"}}); status != 126 {
			t.Errorf("got the status %d in a file system without programs, want 126: %s", status, out)
		}
	})
	t.Run("hidden sources", func(t *testing.T) {
		expectOutput(t, set.Start, "ls -A "+directory+"; ls -A "+runtime+"; cat /mnt/hidden/file /mnt/session/shared", "changed\nshared")
	})
	t.Run("later", func(t *testing.T) {
		process, err := set.Start(t.Context(), netns.Program{Args: []string{"sh", "-c", "until [ -e /mnt/later/file ]; do sleep 0.1; done"}, Env: os.Environ()})
		if err != nil {
			t.Fatal(err)
		}
		defer process.Close()
		err = set.Mount(t.Context(), []netns.Mount{{Target: "/mnt/later", Type: "tmpfs"}, {Source: "/etc/hostname", Target: "/mnt/later/file"}})
		if err != nil {
			t.Fatal(err)
		}
		if status, err := process.Wait(); err != nil || status != 0 {
			t.Errorf("the program that was already running got the status %d (%v)", status, err)
		}
		// An error affects neither the set nor the connection to it.
		if err := set.Mount(t.Context(), []netns.Mount{{Source: "/nonexistent", Target: "/mnt/x"}}); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("got the error %v for a missing source", err)
		}
		expectOutput(t, set.Start, "ls -d /mnt/x 2> /dev/null || echo missing", "missing")
	})
	t.Run("covers", func(t *testing.T) {
		shell(t, set.Start, "mkdir -p /mnt/covers/directory; echo content | tee /mnt/covers/directory/file > /mnt/covers/file")
		var mounts []netns.Mount
		for _, name := range []string{"missing", "missing/directory", "file", "file/directory", "directory"} {
			mounts = append(mounts, netns.Mount{Target: "/mnt/covers/" + name, Type: "tmpfs", SkipMissing: true})
		}
		if err := set.Mount(t.Context(), mounts); err != nil {
			t.Fatal(err)
		}
		// There is nothing new, but the content of the directory has disappeared.
		expectOutput(t, set.Start, "cd /mnt/covers; ls -A . directory; cat file", ".:\ndirectory\nfile\n\ndirectory:\ncontent")
		unknown := []netns.Mount{{Target: "/mnt/covers/directory", Type: "nonexistent", SkipMissing: true}}
		if err := set.Mount(t.Context(), unknown); !errors.Is(err, unix.ENODEV) {
			t.Errorf("got the error %v for an unknown file system", err)
		}

		// A link leads to the file that disappears, unless this is not permitted.
		shell(t, set.Start, "ln -s file /mnt/covers/link")
		m := netns.Mount{Source: os.DevNull, Target: "/mnt/covers/link", SkipMissing: true, Exact: true}
		if err := set.Mount(t.Context(), []netns.Mount{m}); err == nil || !strings.Contains(err.Error(), "/mnt/covers/link is a symbolic link") {
			t.Errorf("got the error %v for a link", err)
		}
		expectOutput(t, set.Start, "cat /mnt/covers/file", "content")
		m.Exact = false
		if err := set.Mount(t.Context(), []netns.Mount{m}); err != nil {
			t.Fatal(err)
		}
		expectOutput(t, set.Start, "cat /mnt/covers/file; readlink /mnt/covers/link", "file")
	})
	t.Run("separate", func(t *testing.T) { testSeparateDirectory(t) })
	t.Run("links", func(t *testing.T) {
		expectOutput(t, set.Start, "readlink /mnt/links/file /mnt/linked; cat /mnt/new/through", "new/file\n/mnt/new\nsingle file")
		existing := []netns.Mount{{Source: "x", Target: "/mnt/new/file", Link: true}}
		if err := set.Mount(t.Context(), existing); !errors.Is(err, fs.ErrExist) {
			t.Errorf("got the error %v for a link in place of a file", err)
		}
	})
	t.Run("original", func(t *testing.T) { testOriginalSource(t) })
	t.Run("substitute", func(t *testing.T) { testSubstitute(t) })
	t.Run("prepared links", func(t *testing.T) { testPreparedLinks(t) })
	t.Run("read-only", func(t *testing.T) { testReadOnlyMount(t) })
	t.Run("missing source", func(t *testing.T) {
		for source, original := range map[string]bool{"/nonexistent": false, runtime + "/session": false, runtime + "/missing": true} {
			set, err := netns.Create(t.Context(), netns.Config{
				UserNamespace: !privileged(), RuntimeDir: runtime, Mounts: []netns.Mount{{Source: source, Target: "/mnt", Original: original}},
			})
			if err == nil {
				set.Close()
			}
			want := fmt.Sprintf("cannot create the namespaces: cannot mount %s at /mnt: open %[1]s: no such file or directory", source)
			if err == nil || err.Error() != want {
				t.Errorf("got the error %v, want %s", err, want)
			}
		}
	})

	if after := mountsOfSystem(t); after != before {
		t.Errorf("the mounts of the system have changed from\n%s\nto\n%s", before, after)
	}
	if entries, err := os.ReadDir("/mnt"); err != nil || len(entries) > 0 {
		t.Errorf("/mnt of the system contains %v (%v)", entries, err)
	}
	checkFile(t, runtime+"/session/shared", "shared")
}

// testOriginalSource mounts both versions of a file in /etc, and changes them.
func testOriginalSource(t *testing.T) {
	directory := t.TempDir()
	set := createSet(t, netns.Config{
		EtcDir: t.TempDir(), Files: map[string]netns.File{"/etc/hostname": {Content: []byte("own"), Mode: 0o644}},
		Mounts: []netns.Mount{
			{Source: "/etc/hostname", Target: directory + "/original", Original: true},
			{Source: "/etc/hostname", Target: directory + "/own"},
			{Source: directory, Target: "/etc/pallium-test/new", Original: true},
		},
	})
	host, err := os.ReadFile("/etc/hostname")
	if err != nil {
		t.Fatal(err)
	}
	expectOutput(t, set.Start, "cd "+directory+"; cat original own", string(host)+"own")
	replaced := map[string]netns.File{"/etc/hostname": {Content: []byte("new"), Mode: 0o644}}
	if err := set.ReplaceFiles(t.Context(), replaced); err != nil {
		t.Fatal(err)
	}
	expectOutput(t, set.Start, "cd "+directory+"; cat original own /etc/hostname", string(host)+"newnew")
	// The directory of the host is visible below /etc, but the way to it is not part of the host.
	shell(t, set.Start, "echo changed > /etc/pallium-test/new/file")
	checkFile(t, directory+"/file", "changed\n")
	if _, err := os.Lstat("/etc/pallium-test"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a directory has appeared in /etc of the host (%v)", err)
	}
}

// testSubstitute mounts something in directories in which the user must not create files.
func testSubstitute(t *testing.T) {
	directory := t.TempDir()
	writeFile(t, directory+"/file", "content")
	parent := "/usr/local"
	if privileged() { // Even root cannot create files there.
		parent = t.TempDir()
		writeFile(t, parent+"/lib/file", "")
		if err := errors.Join(unix.Mount(parent, parent, "", unix.MS_BIND, ""), unix.Mount("", parent, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, "")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := unix.Unmount(parent, 0); err != nil {
				t.Error(err)
			}
		})
	}
	before := describeTree(t, parent)
	set := createSet(t, netns.Config{Mounts: []netns.Mount{
		{Source: directory + "/file", Target: parent + "/pallium-test/a/file"},
		{Source: directory, Target: parent + "/pallium-test-2"},
		{Source: directory + "/file", Target: parent + "/lib/pallium-test"},
	}})
	expectOutput(t, set.Start, "cd "+parent+"; cat pallium-test/a/file pallium-test-2/file lib/pallium-test", "contentcontentcontent")
	// All other files are still there, and those that the user can change are the same as before.
	names := func(directory string) string { return "cd " + directory + " && ls -A | grep -v pallium-test" }
	for _, directory := range []string{parent, parent + "/lib"} {
		want, err := exec.Command("sh", "-c", names(directory)).Output()
		if err != nil {
			t.Fatal(err)
		}
		expectOutput(t, set.Start, names(directory), strings.TrimSpace(string(want)))
		expectOutput(t, set.Start, "stat --format %a "+directory, modeOf(t, directory))
	}
	shell(t, set.Start, "echo changed > "+parent+"/pallium-test-2/file")
	checkFile(t, directory+"/file", "changed\n")
	// The new directories do not give the user more permissions, for example for a library that the programs of root use.
	expectOutput(t, set.Start, "cd "+parent+"; for path in new lib/new pallium-test/new pallium-test/a/new; do ! mkdir $path || echo $path; done 2> /dev/null", "")
	if after := describeTree(t, parent); after != before {
		t.Errorf("%s has changed on the host", parent)
	}
	if privileged() {
		testDirectoryOfUser(t)
	}
}

// testDirectoryOfUser mounts something in directories of another user. Root does not use its privileges there.
func testDirectoryOfUser(t *testing.T) {
	directory, user := t.TempDir(), tester(t)
	writeFile(t, directory+"/source", "content")
	writeFile(t, directory+"/closed/sub/file", "own")
	if err := errors.Join(os.Symlink("sub/file", directory+"/closed/link"), os.Mkdir(directory+"/open", 0o700)); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]fs.FileMode{"open": 0o750, "closed": 0o511} {
		if err := errors.Join(os.Chown(directory+"/"+name, user.UID, user.GID), os.Chmod(directory+"/"+name, mode)); err != nil {
			t.Fatal(err)
		}
	}
	before := describeTree(t, directory+"/closed")
	umask := unix.Umask(0o077) // The new files are for all users even so.
	set := createSet(t, netns.Config{Mounts: []netns.Mount{
		{Source: directory + "/source", Target: directory + "/open/a/file", Exact: true}, {Source: directory + "/source", Target: directory + "/closed/b/file", Exact: true},
	}})
	unix.Umask(umask)
	expectOutput(t, set.Start, "cd "+directory+"; cat open/a/file closed/b/file closed/link; stat --format ' %u %g %a' open open/a closed; ls -A closed",
		fmt.Sprintf("contentcontentown %d %d 750\n %[1]d %d 755\n %[1]d %[2]d 511\nb\nlink\nsub", user.UID, user.GID))
	if owner := ownerOfFile(t, directory+"/open/a/file"); owner != user.UID {
		t.Errorf("the new file belongs to the user %d", owner)
	}
	if mode := modeOf(t, directory+"/open/a/file"); mode != "644" {
		t.Errorf("the new file has the permissions %s", mode)
	}
	if after := describeTree(t, directory+"/closed"); after != before {
		t.Errorf("a directory that the user cannot change has changed from\n%s\nto\n%s", before, after)
	}
}

// modeOf returns the permissions of a file as an octal number.
func modeOf(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return strconv.FormatUint(uint64(info.Mode().Perm()), 8)
}

// testPreparedLinks mounts something in a directory that a program of a former session could change, for example in the home
// directory of a virtual user. The program has put links there that would lead out of the namespaces.
func testPreparedLinks(t *testing.T) {
	directory, outside := t.TempDir(), t.TempDir()
	links := []string{"/proc/self/root", "/proc/1/root", "/proc/self/cwd", "/proc/thread-self/root", "root/../root"}
	for i := range 20 {
		links = append(links, "/proc/self/fd/"+strconv.Itoa(i), "/proc/1/fd/"+strconv.Itoa(i))
	}
	if err := os.Symlink("/proc/self/root", directory+"/root"); err != nil {
		t.Fatal(err)
	}
	for i, link := range links {
		name := fmt.Sprintf("%s/link-%d", directory, i)
		if err := os.Symlink(link, name); err != nil {
			t.Fatal(err)
		}
		mounts := []netns.Mount{
			{Target: "/", Type: "tmpfs"}, {Source: directory, Target: directory}, {Source: directory, Target: name + outside + "/new"},
		}
		set, err := netns.Create(t.Context(), netns.Config{UserNamespace: !privileged(), Mounts: mounts})
		if err == nil {
			set.Close()
		}
		if !errors.Is(err, unix.ELOOP) && !errors.Is(err, fs.ErrNotExist) { // Some of the files are not open.
			t.Errorf("a link to %s: got the error %v, want %v", link, err, unix.ELOOP)
		}
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("there are new files outside of the namespaces: %v (%v)", entries, err)
	}
}

// testReadOnlyMount checks that a mount keeps its other restrictions when it becomes read-only.
func testReadOnlyMount(t *testing.T) {
	directory := t.TempDir()
	set := createSet(t, netns.Config{Mounts: []netns.Mount{{Target: directory, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC}}})
	shell(t, set.Start, "mkdir "+directory+"/source; echo content > "+directory+"/source/file")
	if err := set.Mount(t.Context(), []netns.Mount{{Source: directory + "/source", Target: directory + "/target", ReadOnly: true}}); err != nil {
		t.Fatal(err)
	}
	script := "cd " + directory + "; cat target/file; touch target/file 2> /dev/null || echo read-only; touch source/file; " +
		"while read -r _ _ _ _ target options _; do case $target in $PWD/target) echo $options;; esac; done < /proc/self/mountinfo"
	expectOutput(t, set.Start, script, "content\nread-only\nro,nosuid,nodev,noexec,relatime")
}

// testSeparateDirectory gives a set of namespaces its own version of a directory with all kinds of files.
func testSeparateDirectory(t *testing.T) {
	directory := t.TempDir()
	writeFile(t, directory+"/program.pid", "1")
	writeFile(t, directory+"/service/file", "content")
	writeFile(t, directory+"/hidden/file", "content")
	listener, err := net.Listen("unix", directory+"/socket")
	err = errors.Join(err, unix.Mkfifo(directory+"/fifo", 0o600), os.Symlink("service/file", directory+"/link"),
		os.Symlink("nowhere", directory+"/broken-link"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "answer") }))
	set := createSet(t, netns.Config{Mounts: []netns.Mount{{Target: directory + "/covered", Type: "tmpfs"}, {Target: directory + "/service/deeper", Type: "tmpfs"}}})
	shell(t, set.Start, "cd "+directory+"; echo inside > covered/file; echo deeper > service/deeper/file")
	if err := set.Separate(t.Context(), directory, "hidden", "missing"); err != nil {
		t.Fatal(err)
	}
	expectOutput(t, set.Start, "cd "+directory+"; ls -A; stat --format %a .; readlink broken-link; cat link covered/file service/deeper/file; stat --format %F fifo",
		"broken-link\ncovered\nfifo\nlink\nservice\nsocket\n755\nnowhere\ncontentinside\ndeeper\nfifo")
	expectOutput(t, set.Start, "curl -sS --unix-socket "+directory+"/socket http://service", "answer")
	shell(t, set.Start, "cd "+directory+"; echo changed > service/file; echo 2 > program.pid; mkdir hidden; touch hidden/new new")
	checkFile(t, directory+"/service/file", "changed\n")
	checkFile(t, directory+"/program.pid", "1")
	for _, name := range []string{"new", "hidden/new"} {
		if _, err := os.Lstat(directory + "/" + name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is visible outside: %v", name, err)
		}
	}
	if err := set.Separate(t.Context(), directory+"/missing"); err != nil {
		t.Errorf("got the error %v for a directory that does not exist", err)
	}
}

// TestRootMount replaces the whole root directory.
func TestRootMount(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	runtime := runtimeDirectory(t)
	writeFile(t, runtime+"/state", "secret")
	set := createSet(t, netns.Config{
		EtcDir:     t.TempDir(),
		RuntimeDir: runtime,
		Files:      map[string]netns.File{dns.ResolvConfPath: {Content: []byte("nameserver 192.0.2.1\n"), Mode: 0o644}},
		Mounts: []netns.Mount{
			{Target: "/", Type: "tmpfs"},
			{Source: "/usr", Target: "/usr"},
			{Source: "/usr/bin", Target: "/bin"},
			{Source: "/usr/lib", Target: "/lib"},
			{Source: "/usr/lib64", Target: "/lib64"},
			{Source: "/etc", Target: "/etc"},
			{Target: "/tmp", Type: "tmpfs"},
			{Source: filepath.Dir(runtime), Target: "/runtime"},
			{Source: runtime, Target: "/state"},
		},
	})
	expectOutput(t, set.Start, "echo /*; pwd", "/bin /etc /lib /lib64 /proc /runtime /state /tmp /usr\n/")
	// The state of the sessions remains hidden in every place.
	expectOutput(t, set.Start, "ls -A /state /runtime/"+filepath.Base(runtime), "/runtime/"+filepath.Base(runtime)+":\n\n/state:")
	// The set still has its own /etc.
	expectOutput(t, set.Start, "cat /etc/resolv.conf", "nameserver 192.0.2.1")
	// The old root directory cannot be reached, neither through the init process nor through a mount.
	expectOutput(t, set.Start, "cd /proc/1/root; echo *; cd /proc/1/cwd; echo *", "bin etc lib lib64 proc runtime state tmp usr\nbin etc lib lib64 proc runtime state tmp usr")
	expectOutput(t, set.Start, "cut -d ' ' -f 5 /proc/self/mountinfo | grep -E '^/(|proc|run|boot|dev)$' | sort | uniq -c | tr -s ' '",
		"1 /\n 1 /proc")
	// Mounts are still possible.
	if err := set.Mount(t.Context(), []netns.Mount{{Source: "/usr/share", Target: "/share"}}); err != nil {
		t.Error(err)
	}
	expectOutput(t, set.Start, "ls -d /share/doc", "/share/doc")

	t.Run("denied", func(t *testing.T) { testDeniedPaths(t) })
	t.Run("later files", func(t *testing.T) { testLaterFiles(t) })
	t.Run("read-only", func(t *testing.T) { testReadOnlyRoot(t) })
}

// testReadOnlyRoot checks that programs cannot change a read-only root directory, in contrast to what other mounts put into it.
func testReadOnlyRoot(t *testing.T) {
	const flags = unix.MS_NOSUID | unix.MS_NODEV
	directory := t.TempDir()
	writeFile(t, directory+"/file", "content")
	set := createSet(t, netns.Config{Mounts: []netns.Mount{
		{Target: "/", Type: "tmpfs", Flags: flags, ReadOnly: true}, {Source: "/usr", Target: "/usr"}, {Source: "/dev/null", Target: "/dev/null"},
		{Source: "usr/bin", Target: "/bin", Link: true}, {Source: "usr/lib", Target: "/lib", Link: true}, {Source: "usr/lib64", Target: "/lib64", Link: true},
		{Target: "/home/own", Type: "tmpfs"}, {Target: "/home/fixed", Type: "tmpfs", Flags: flags | unix.MS_NOEXEC, ReadOnly: true}, {Source: directory, Target: "/home/fixed/a/b"},
	}})
	expectOutput(t, set.Start, `echo x > /home/own/file; echo changed > /home/fixed/a/b/file
		for path in / /home /home/fixed /home/fixed/a; do ! mkdir $path/new || echo $path; done 2> /dev/null; ! rm /lib64 2> /dev/null || echo removed
		while read -r _ _ _ _ target options _; do case $target in /|/home/*) echo $target $options;; esac; done < /proc/self/mountinfo`,
		"/ ro,nosuid,nodev,relatime\n/home/own rw,relatime\n/home/fixed ro,nosuid,nodev,noexec,relatime\n/home/fixed/a/b rw,relatime")
	checkFile(t, directory+"/file", "changed\n")
}

// testLaterFiles replaces files in /etc after the start of a program. Programs only see the new versions where they have seen
// the old ones.
func testLaterFiles(t *testing.T) {
	directory := t.TempDir()
	writeFile(t, directory+"/own", "own\n")
	file := func(content string) map[string]netns.File {
		return map[string]netns.File{dns.ResolvConfPath: {Content: []byte(content + "\n"), Mode: 0o644}}
	}
	common := []netns.Mount{{Target: "/", Type: "tmpfs"}, {Source: "/usr", Target: "/usr"}, {Source: "/dev/null", Target: "/dev/null"}}
	for _, link := range []string{"bin", "lib", "lib64"} {
		common = append(common, netns.Mount{Source: "usr/" + link, Target: "/" + link, Link: true})
	}
	for name, test := range map[string]struct {
		mounts    []netns.Mount
		see       []string // the paths at which programs see the file
		otherwise string   // what they see at the usual path in place of it
	}{
		"directory": {mounts: []netns.Mount{{Source: "/etc", Target: "/etc"}}, see: []string{"/etc/resolv.conf"}},
		"files": {
			mounts: []netns.Mount{{Source: "/etc/resolv.conf", Target: "/etc/resolv.conf"}, {Source: "/etc/resolv.conf", Target: "/a/b"}},
			see:    []string{"/etc/resolv.conf", "/a/b"},
		},
		"covered": {
			mounts: []netns.Mount{{Source: "/etc", Target: "/etc"}, {Source: directory + "/own", Target: "/etc/resolv.conf"}}, otherwise: "own",
		},
		"denied":   {mounts: []netns.Mount{{Source: "/etc", Target: "/etc"}, {Target: "/etc/resolv.conf", Deny: true}}},
		"excluded": {otherwise: "missing"},
		"read-only": {
			mounts: []netns.Mount{
				{Source: "/etc", Target: "/etc", Exact: true, ReadOnly: true}, {Source: directory + "/own", Target: "/etc/pallium-test/file", Exact: true},
				{Target: "/etc/ssl", Type: "tmpfs", Exact: true},
			},
			see: []string{"/etc/resolv.conf"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			set := createSet(t, netns.Config{EtcDir: t.TempDir(), Files: file("first"), Mounts: append(common[:len(common):len(common)], test.mounts...)})
			if test.see == nil {
				test.see = []string{"/etc/resolv.conf"}
			}
			script := "for path in " + strings.Join(test.see, " ") + "; do cat $path 2> /dev/null || echo missing; done"
			for _, content := range []string{"first", "second", "third"} {
				if content != "first" {
					if err := set.ReplaceFiles(t.Context(), file(content)); err != nil {
						t.Fatal(err)
					}
				}
				if test.otherwise != "" || name == "denied" {
					content = test.otherwise
				}
				expectOutput(t, set.Start, script, strings.TrimSpace(strings.Repeat(content+"\n", len(test.see))))
			}
			if name == "read-only" { // This does not affect the mounts in the directory.
				expectOutput(t, set.Start, `for path in /etc/new /etc/hosts /etc/pallium-test/new /etc/ssl/new; do (echo x > $path) 2>&1 | sed 's/.*: //'; done
					rm /etc/hosts 2>&1 | sed 's/.*: //'; cat /etc/pallium-test/file /etc/ssl/new`, strings.Repeat("Read-only file system\n", 4)+"own\nx")
			}
		})
	}
	checkFile(t, directory+"/own", "own\n")
}

// testDeniedPaths covers files, so that programs can see that they exist, but nothing else.
func testDeniedPaths(t *testing.T) {
	directory := t.TempDir()
	writeFile(t, directory+"/secret/file", "secret")
	writeFile(t, directory+"/file", "secret")
	writeFile(t, directory+"/visible", "content")
	if err := os.Symlink("file", directory+"/link"); err != nil {
		t.Fatal(err)
	}
	mounts := []netns.Mount{{Target: "/", Type: "tmpfs"}, {Source: "/usr", Target: "/usr"}, {Source: "/etc", Target: "/etc"}}
	for _, link := range []string{"bin", "lib", "lib64"} {
		mounts = append(mounts, netns.Mount{Source: "usr/" + link, Target: "/" + link, Link: true})
	}
	mounts = append(mounts, netns.Mount{Source: directory, Target: "/data"}, netns.Mount{Source: "/", Target: "/host"})
	for _, name := range []string{"secret", "link", "missing", "visible/missing"} {
		mounts = append(mounts, netns.Mount{Target: "/data/" + name, Deny: true})
	}
	set := createSet(t, netns.Config{Mounts: mounts})
	// Nothing remains of the file that covers the others, and it does not hide anything of the system.
	expectOutput(t, set.Start, "ls -A /; cat /host"+directory+"/visible", "bin\ndata\netc\nhost\nlib\nlib64\nproc\nusr\ncontent")
	const script = `cd /data; ls -A; stat --format '%a %F' secret file; cat visible; for f in file link; do cat $f 2>&1 || true; done
		ls -A secret 2>&1 || true; for f in file link secret/file; do (echo changed > $f) 2>&1 | sed 's/.*: //'; done; rm -f file 2>&1 || true`
	const names = "file\nlink\nsecret\nvisible\n0 directory\n0 regular empty file\ncontent"
	// Root can open every file, but there is nothing to see.
	expectOutput(t, set.Start, script, names+
		"Read-only file system\nRead-only file system\nRead-only file system\nrm: cannot remove 'file': Device or resource busy")
	user := originalUser(t)
	want := names + "cat: file: Permission denied\ncat: link: Permission denied\nls: cannot open directory 'secret': Permission denied\n" +
		"Read-only file system\nRead-only file system\nPermission denied\nrm: cannot remove 'file': "
	if got := shellAs(t, set.Start, user, script); !strings.HasPrefix(got, want) {
		t.Errorf("a user sees %q, want %q", got, want)
	}
	// The user cannot remove what covers the files, not even as root in another user namespace.
	out := shellAs(t, set.Start, user, "for f in file secret; do unshare --user --map-root-user --mount umount /data/$f 2>&1 || true; done")
	if strings.Count(out, "umount") != 2 {
		t.Errorf("umount has written %q", out)
	}
	checkFile(t, directory+"/file", "secret")
	checkFile(t, directory+"/secret/file", "secret")
}

// describeTree lists the files below a directory with everything that a program could change.
func describeTree(t *testing.T, directory string) string {
	t.Helper()
	var result strings.Builder
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrPermission) { // Without root privileges, some directories cannot be read, and so not be changed.
			fmt.Fprintln(&result, path, "is not accessible")
			return nil
		} else if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		target, _ := os.Readlink(path)
		fmt.Fprintln(&result, path, info.Mode(), info.Size(), info.ModTime(), target)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result.String()
}

// TestResolvConfOverlay checks that each set has its own /etc, and that nothing that happens there affects the system.
func TestResolvConfOverlay(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	// On this system, the file is a link to another one outside of /etc, which must not change either.
	target, err := filepath.EvalSymlinks(dns.ResolvConfPath)
	if err != nil {
		t.Fatal(err)
	}
	if target == dns.ResolvConfPath {
		t.Fatalf("%s is not a link, so the test cannot show that the link is not followed", target)
	}
	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	before := describeTree(t, "/etc")

	// The characters have a special meaning in the options of an overlay.
	directory := t.TempDir() + `/a b,c:d\e`
	var sets []*netns.Namespace
	for _, name := range []string{"first", "second", "third"} {
		config := netns.Config{EtcDir: filepath.Join(directory, name)}
		if err := os.MkdirAll(config.EtcDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if name != "third" {
			config.Files = map[string]netns.File{
				dns.ResolvConfPath: {Content: []byte("# " + name + "\n"), Mode: 0o644}, "/etc/new/file": {Content: []byte("new"), Mode: 0o600},
			}
		}
		sets = append(sets, createSet(t, config))
	}
	for i, want := range []string{"# first", "# second", strings.TrimSpace(string(content))} {
		expectOutput(t, sets[i].Start, "cat /etc/resolv.conf", want)
	}
	expectOutput(t, sets[0].Start, "cat /etc/new/file; cat /etc/passwd | wc -l; stat --format '%a %F' /etc /etc/resolv.conf /etc/new/file",
		"new"+shell(t, sets[2].Start, "wc -l < /etc/passwd")+"\n755 directory\n644 regular file\n600 regular file")
	expectOutput(t, sets[2].Start, "ls -d /etc/new 2> /dev/null || echo missing", "missing")

	t.Run("replace", func(t *testing.T) {
		files := map[string]netns.File{dns.ResolvConfPath: {Content: []byte("# replaced\n"), Mode: 0o644}}
		if err := sets[0].ReplaceFiles(t.Context(), files); err != nil {
			t.Fatal(err)
		}
		for i, want := range []string{"# replaced", "# second"} {
			expectOutput(t, sets[i].Start, "cat /etc/resolv.conf", want)
		}
		if err := sets[0].ReplaceFiles(t.Context(), map[string]netns.File{"/usr/file": {}}); err == nil {
			t.Error("a file outside of /etc could be replaced")
		}
		expectOutput(t, sets[0].Start, "ls -A /etc | grep '^\\.pallium' || echo none", "none") // no temporary files
	})
	t.Run("changes by programs", func(t *testing.T) {
		shell(t, sets[1].Start, "echo '# changed' > /etc/resolv.conf; rm /etc/hosts; mkdir /etc/hosts; echo x > /etc/hosts/x; ln -s /tmp /etc/link")
		expectOutput(t, sets[1].Start, "cat /etc/resolv.conf /etc/hosts/x", "# changed\nx")
		expectOutput(t, sets[0].Start, "cat /etc/resolv.conf; test -f /etc/hosts", "# replaced")
	})
	t.Run("read", func(t *testing.T) {
		shell(t, sets[0].Start, "cd /etc; ln -s new/file own-link; mkfifo fifo; head -c 2M /dev/zero > large; head -c 1M /dev/zero > limit; touch empty")
		for path, want := range map[string]string{
			dns.ResolvConfPath: "# replaced\n", "/etc/own-link": "new", "/etc/empty": "", "/etc/limit": strings.Repeat("\x00", 1<<20),
		} {
			if got, err := sets[0].ReadFile(t.Context(), path); err != nil || string(got) != want {
				t.Errorf("got %d bytes %.100q and the error %v from %s, want %.100q", len(got), got, err, path, want)
			}
		}
		if _, err := sets[1].ReadFile(t.Context(), "/etc/own-link"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("got the error %v for a file of another set", err)
		}
		for _, path := range []string{"/etc/fifo", "/etc/large", "/etc", "/dev/zero", "/etc/missing/file"} {
			if got, err := sets[0].ReadFile(t.Context(), path); err == nil {
				t.Errorf("got %d bytes from %s", len(got), path)
			}
		}
	})
	if privileged() {
		t.Run("changes by the system", func(t *testing.T) {
			// Programs like NetworkManager replace the file. This must not have an effect on the sets, unlike with a bind mount.
			old := dns.ResolvConfPath + ".old"
			if err := os.Rename(dns.ResolvConfPath, old); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.Rename(old, dns.ResolvConfPath); err != nil {
					t.Error(err)
				}
			}()
			writeFile(t, dns.ResolvConfPath, "# system\n")
			expectOutput(t, sets[0].Start, "cat /etc/resolv.conf", "# replaced")
		})
		// The renaming has changed the time of the directory itself.
		_, before, _ = strings.Cut(before, "\n")
	}

	for _, set := range sets {
		if err := set.Close(); err != nil {
			t.Error(err)
		}
	}
	if after := describeTree(t, "/etc"); !strings.HasSuffix(after, before) {
		t.Errorf("/etc of the system has changed from\n%s\nto\n%s", before, after)
	}
	checkFile(t, target, string(content))
	entries, err := filepath.Glob(strings.ReplaceAll(directory, `\`, `\\`) + "/*/*")
	if err != nil || len(entries) > 0 {
		t.Errorf("the overlays have left %v behind (%v)", entries, err)
	}
}

// TestCreateCancelled cancels the creation of a set at different times.
func TestCreateCancelled(t *testing.T) {
	if !asSupervisor(t) {
		return
	}
	cancelled := 0
	directory := t.TempDir()
	for i := range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), time.Duration(i)*20*time.Millisecond)
		set, err := netns.Create(ctx, netns.Config{UserNamespace: !privileged(), EtcDir: directory})
		cancel()
		switch {
		case err == nil:
			if err := set.Close(); err != nil {
				t.Error(err)
			}
		case errors.Is(err, context.DeadlineExceeded):
			cancelled++
		default:
			t.Errorf("got the error %v", err)
		}
		if entries, err := os.ReadDir(directory); err != nil || len(entries) > 0 {
			t.Fatalf("the directory still contains %v (%v)", entries, err)
		}
	}
	t.Logf("%d attempts were cancelled", cancelled)
	if cancelled == 0 {
		t.Error("no attempt was cancelled")
	}
}
