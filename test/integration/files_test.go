package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// sandboxes are running sessions in which a directory of the host is hidden by a file system of their own.
type sandboxes struct {
	directory string // the hidden directory
}

// startSandboxes runs two sessions of the profile "files" and one of the profile "other". The current directory is a new one,
// which the sandboxes share with the host.
func startSandboxes(t *testing.T) sandboxes {
	t.Helper()
	s := sandboxes{t.TempDir()}
	t.Chdir(t.TempDir())
	addProfile(t, "files", waitingProfile)
	addProfile(t, "other", waitingProfile)
	for _, sandbox := range []string{"files", "files 1", "other"} {
		startWaiting(t, "--new-session", strings.Fields(sandbox)[0])
		s.exec(t, sandbox, "mount -t tmpfs -o mode=755 tmpfs "+s.directory)
	}
	return s
}

// path returns the path of a file in the directory that is different everywhere.
func (s sandboxes) path(name string) string { return filepath.Join(s.directory, name) }

// exec runs a script with root privileges in the hidden directory of a sandbox and returns its output. The sandbox is
// the name of a profile and, if it is not 0, the index of the session.
func (s sandboxes) exec(t *testing.T, sandbox, script string) string {
	t.Helper()
	profile, index, _ := strings.Cut(sandbox, " ")
	if index == "" {
		index = "0"
	}
	got := pallium(t, "exec", "--root", "-s", index, profile, "sh", "-ec", "cd "+s.directory+"; umask 022; "+script)
	if got.status != 0 || got.stderr != "" {
		t.Fatalf("%s: the script %q has failed: %+v", sandbox, script, got)
	}
	return strings.TrimSuffix(got.stdout, "\n")
}

// expectFile compares the content, the mode and the owner of a file on the host.
func expectFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Error(err)
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content || info.Mode() != mode {
		t.Errorf("%s has the content %q and the mode %v, want %q and %v", path, got, info.Mode(), content, mode)
	}
	if owner := info.Sys().(*syscall.Stat_t).Uid; int(owner) != os.Getuid() {
		t.Errorf("%s belongs to the user %d", path, owner)
	}
}

// expectMissing checks that a file does not exist on the host.
func expectMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("%s exists (%v)", path, err)
	}
}

// succeeds runs pallium, which must not print anything.
func succeeds(t *testing.T, args ...string) {
	t.Helper()
	pallium(t, args...).expect(t, 0, "", "")
}

func TestCopy(t *testing.T) {
	s := startSandboxes(t)
	defer syscall.Umask(syscall.Umask(0o022))

	t.Run("from_sandbox", func(t *testing.T) {
		s.exec(t, "files", "echo sandbox > from; chmod 750 from")
		writeFile(t, s.path("from"), "host")
		succeeds(t, "cp", "--from", "files", s.path("from"), "copy")
		expectFile(t, "copy", "sandbox\n", 0o750)
		if got := s.exec(t, "files", "cat from"); got != "sandbox" {
			t.Errorf("the original has the content %q", got)
		}
		// Relative paths of the sandbox start in its root directory.
		succeeds(t, "cp", "--from=files", strings.TrimPrefix(s.path("from"), "/"), "relative")
		expectFile(t, "relative", "sandbox\n", 0o750)
		pallium(t, "cp", "--from", "files", s.path("missing"), "x").expect(t, 1, "",
			"Error: open "+s.path("missing")+" in the sandbox: no such file or directory\n")
		expectMissing(t, "x")
	})

	t.Run("to_sandbox", func(t *testing.T) {
		writeFile(t, "to", "host")
		succeeds(t, "cp", "--to", "files", "to", s.path("to"))
		if got := s.exec(t, "files", "cat to; stat --format ' %a %u' to"); got != "host 644 0" {
			t.Errorf("got the file %q", got)
		}
		expectMissing(t, s.path("to"))
		// The content is replaced, but not the file itself.
		s.exec(t, "files", "chmod 640 to; ln to same")
		writeFile(t, "to", "new")
		succeeds(t, "cp", "--to", "files", "to", s.path("to"))
		if got := s.exec(t, "files", "cat same; stat --format ' %a' to"); got != "new 640" {
			t.Errorf("got the file %q", got)
		}
	})

	t.Run("between_sandboxes", func(t *testing.T) {
		s.exec(t, "files", "echo first > between; chmod 600 between")
		succeeds(t, "cp", "--from", "files", s.path("between"), "--to", "other", s.path("arrived"))
		if got := s.exec(t, "other", "cat arrived; stat --format '%a' arrived; ls"); got != "first\n600\narrived" {
			t.Errorf("got the files %q", got)
		}
		expectMissing(t, s.path("arrived"))
	})

	t.Run("session", func(t *testing.T) {
		s.exec(t, "files 1", "echo second > number")
		s.exec(t, "files", "echo first > number")
		for _, options := range [][]string{{"-s", "1"}, {"--session=1"}} {
			succeeds(t, append(append([]string{"cp"}, options...), "--from", "files", s.path("number"), "number")...)
			expectFile(t, "number", "second\n", 0o644)
		}
		// The index is that of both sandboxes.
		succeeds(t, "cp", "-s", "1", "--from", "files", s.path("number"), "--to", "files", s.path("number-2"))
		if got := s.exec(t, "files 1", "cat number-2"); got != "second" {
			t.Errorf("got the content %q", got)
		}
		if got := s.exec(t, "files", "ls number*"); got != "number" {
			t.Errorf("the first sandbox contains %q", got)
		}
		pallium(t, "cp", "-s", "1", "--from", "files", s.path("number"), "--to", "other", s.path("number")).
			expect(t, 1, "", "Error: other: there is no running session with the index 1\n")
	})

	t.Run("host", func(t *testing.T) {
		writeFile(t, "a", "content")
		succeeds(t, "cp", "a", "b")
		expectFile(t, "b", "content", 0o644)
	})

	t.Run("into_directory", func(t *testing.T) {
		s.exec(t, "files", "echo sandbox > name; mkdir directory")
		if err := os.Mkdir("directory", 0o755); err != nil {
			t.Fatal(err)
		}
		succeeds(t, "cp", "--from", "files", s.path("name"), "directory")
		expectFile(t, "directory/name", "sandbox\n", 0o644)
		writeFile(t, "from-host", "host")
		succeeds(t, "cp", "--to", "files", "from-host", s.path("directory/"))
		if got := s.exec(t, "files", "cat directory/from-host"); got != "host" {
			t.Errorf("got the content %q", got)
		}
	})

	t.Run("recursive", func(t *testing.T) {
		s.exec(t, "files", "mkdir -p tree/sub/empty; echo 1 > tree/one; echo 2 > tree/sub/two; chmod 700 tree/sub; ln -s ../one tree/sub/link")
		pallium(t, "cp", "--from", "files", s.path("tree"), "tree").expect(t, 1, "",
			"Error: "+s.path("tree")+" in the sandbox is a directory, which can only be copied recursively\n")
		expectMissing(t, "tree")
		for _, option := range []string{"-r", "--recursive"} {
			succeeds(t, "cp", option, "--from", "files", s.path("tree"), "tree"+option)
			expectFile(t, "tree"+option+"/one", "1\n", 0o644)
			expectFile(t, "tree"+option+"/sub/two", "2\n", 0o644)
			expectFile(t, "tree"+option+"/sub/link", "1\n", 0o644) // The link has been followed.
			if info, err := os.Stat("tree" + option + "/sub"); err != nil || info.Mode() != os.ModeDir|0o700 {
				t.Errorf("got the directory %v (%v)", info, err)
			}
			if entries, err := os.ReadDir("tree" + option + "/sub/empty"); err != nil || len(entries) > 0 {
				t.Errorf("got the entries %v (%v)", entries, err)
			}
		}
		succeeds(t, "cp", "-r", "--to", "other", "tree-r", s.path("tree"))
		if got := s.exec(t, "other", "find tree -type f -exec cat {} + | sort; find tree -type d | sort"); got != "1\n1\n2\ntree\ntree/sub\ntree/sub/empty" {
			t.Errorf("got the files %q", got)
		}
		succeeds(t, "cp", "-r", "--from", "files", s.path("tree"), "--to", "other", s.path("tree"))
		if got := s.exec(t, "other", "cat tree/tree/sub/link"); got != "1" {
			t.Errorf("got the content %q", got)
		}
	})

	// Programs in the sandbox can create any links. They must not lead to files of the host.
	t.Run("links", func(t *testing.T) {
		writeFile(t, s.path("target"), "host")
		up := strings.Repeat("../", 20)
		s.exec(t, "files", fmt.Sprintf(`echo sandbox > target
			ln -s %[1]s/target absolute; ln -s %[2]s%[1]s/target relative; ln -s %[1]s directory-link; ln -s absolute chain
			ln -s /proc/1/root%[1]s/target process; mkdir links; ln -s %[1]s/target links/absolute; ln -s %[1]s/new dangling`, s.directory, up))
		for _, path := range []string{"absolute", "relative", "directory-link/target", "chain", up + s.path("target")} {
			succeeds(t, "cp", "--from", "files", s.path(path), "copy-of-link")
			expectFile(t, "copy-of-link", "sandbox\n", 0o644)
			if err := os.Remove("copy-of-link"); err != nil {
				t.Fatal(err)
			}
		}
		succeeds(t, "cp", "-r", "--from", "files", s.path("links"), "copy-of-links")
		expectFile(t, "copy-of-links/absolute", "sandbox\n", 0o644)
		// The links in /proc lead to other places than their text says, so pallium does not follow them.
		if got := pallium(t, "cp", "--from", "files", s.path("process"), "x"); got.status != 1 || !strings.Contains(got.stderr, "too many levels of symbolic links") {
			t.Errorf("got %+v", got)
		}

		writeFile(t, "changed", "changed")
		for i, path := range []string{"absolute", "relative", "directory-link/target"} {
			s.exec(t, "files", "echo sandbox > target")
			succeeds(t, "cp", "--to", "files", "changed", s.path(path))
			if got := s.exec(t, "files", "cat target"); got != "changed" {
				t.Errorf("%d: got the content %q", i, got)
			}
		}
		succeeds(t, "cp", "--to", "files", "changed", s.path("dangling"))
		if got := s.exec(t, "files", "cat new"); got != "changed" {
			t.Errorf("got the content %q", got)
		}
		expectFile(t, s.path("target"), "host", 0o644)
		expectMissing(t, s.path("new"))
	})

	t.Run("same_file", func(t *testing.T) {
		// Without a file system of its own, the sandbox contains the files of the host.
		path, err := filepath.Abs("shared")
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, "content")
		pallium(t, "cp", "--from", "files", path, path).expect(t, 1, "",
			fmt.Sprintf("Error: %s in the sandbox and %s are the same file\n", path, path))
		expectFile(t, path, "content", 0o644)
		// In /etc, it can look as if the sandbox had the same file on another file system. The content remains nevertheless.
		if os.Getuid() == 0 {
			path = "/etc/pallium-test"
			installFile(t, path, "content")
			pallium(t, "cp", "--from", "files", path, path)
			expectFile(t, path, "content", 0o644)
		}
	})

	t.Run("special_files", func(t *testing.T) {
		s.exec(t, "files", "mkfifo pipe")
		for _, path := range []string{s.path("pipe"), "/dev/zero"} {
			pallium(t, "cp", "--from", "files", path, "x").expect(t, 1, "", "Error: copy "+path+" in the sandbox: not a regular file\n")
			expectMissing(t, "x")
		}
	})

	t.Run("interrupt", func(t *testing.T) {
		f := startPallium(t, "cp", "/dev/zero", "/dev/null")
		f.whileRunning(func() error {
			paths, err := filepath.Glob(filepath.Join("/proc", strconv.Itoa(f.cmd.Process.Pid), "fd/*"))
			if err != nil {
				return err
			}
			for _, path := range paths {
				if target, _ := os.Readlink(path); target == "/dev/zero" {
					return nil
				}
			}
			return fmt.Errorf("the source is not open: %v", paths)
		})
		time.Sleep(100 * time.Millisecond)
		f.signal(syscall.SIGINT)
		if status := f.wait(); status != 130 || f.text() != "Interrupted.\n" {
			t.Errorf("got the status %d and the output %q", status, f.text())
		}
	})
}

func TestMove(t *testing.T) {
	s := startSandboxes(t)
	// The permissions do not depend on it.
	defer syscall.Umask(syscall.Umask(0o077))

	t.Run("from_sandbox", func(t *testing.T) {
		s.exec(t, "files", "echo sandbox > from; chmod 664 from")
		writeFile(t, s.path("from"), "host")
		succeeds(t, "mv", "--from", "files", s.path("from"), "moved")
		expectFile(t, "moved", "sandbox\n", 0o664)
		if got := s.exec(t, "files", "ls"); got != "" {
			t.Errorf("the sandbox still contains %q", got)
		}
		expectFile(t, s.path("from"), "host", 0o600)
		pallium(t, "mv", "--from", "files", s.path("from"), "x").expect(t, 1, "",
			"Error: open "+s.path("from")+" in the sandbox: no such file or directory\n")
	})

	t.Run("to_sandbox", func(t *testing.T) {
		writeFile(t, "to", "host")
		s.exec(t, "files", "mkdir directory; echo old > directory/to; ln directory/to same")
		succeeds(t, "mv", "--to", "files", "to", s.path("directory/to"))
		if got := s.exec(t, "files", "cat directory/to same; stat --format '%a %u' directory/to; ls -A directory"); got != "hostold\n600 0\nto" {
			t.Errorf("got %q", got)
		}
		expectMissing(t, "to")
		expectMissing(t, s.path("directory"))
	})

	t.Run("between_sandboxes", func(t *testing.T) {
		s.exec(t, "files", "echo first > between")
		s.exec(t, "other", "mkdir directory")
		succeeds(t, "mv", "--from", "files", s.path("between"), "--to", "other", s.path("directory"))
		if got := s.exec(t, "other", "cat directory/between"); got != "first" {
			t.Errorf("got the content %q", got)
		}
		if got := s.exec(t, "files", "ls"); strings.Contains(got, "between") {
			t.Errorf("the source still contains %q", got)
		}
	})

	t.Run("session", func(t *testing.T) {
		s.exec(t, "files", "echo first > number")
		s.exec(t, "files 1", "echo second > number")
		succeeds(t, "mv", "-s", "1", "--from", "files", s.path("number"), "number")
		expectFile(t, "number", "second\n", 0o644)
		if got := s.exec(t, "files", "cat number"); got != "first" {
			t.Errorf("got the content %q", got)
		}
		succeeds(t, "mv", "--session", "1", "--to", "files", "number", s.path("back"))
		if got := s.exec(t, "files 1", "cat back; ls"); got != "second\nback" {
			t.Errorf("got %q", got)
		}
	})

	t.Run("directory", func(t *testing.T) {
		s.exec(t, "files", "mkdir -p tree/sub; echo 1 > tree/sub/one; ln -s "+s.path("target")+" tree/link; chmod 750 tree")
		succeeds(t, "mv", "--from", "files", s.path("tree"), "tree")
		expectFile(t, "tree/sub/one", "1\n", 0o644)
		if target, err := os.Readlink("tree/link"); err != nil || target != s.path("target") {
			t.Errorf("the link leads to %q (%v)", target, err)
		}
		if info, err := os.Stat("tree"); err != nil || info.Mode() != os.ModeDir|0o750 {
			t.Errorf("got the directory %v (%v)", info, err)
		}
		succeeds(t, "mv", "--to", "other", "tree", s.directory)
		if got := s.exec(t, "other", "find tree | sort"); got != "tree\ntree/link\ntree/sub\ntree/sub/one" {
			t.Errorf("got the files %q", got)
		}
		expectMissing(t, "tree")
	})

	t.Run("links", func(t *testing.T) {
		writeFile(t, s.path("target"), "host")
		s.exec(t, "files", fmt.Sprintf("echo sandbox > target; ln -s %[1]s directory-link; ln -s %[1]s/target link", s.directory))
		// Only the link is moved, but directories on the way to a file can be links.
		succeeds(t, "mv", "--from", "files", s.path("link"), "link")
		if target, err := os.Readlink("link"); err != nil || target != s.path("target") {
			t.Errorf("the link leads to %q (%v)", target, err)
		}
		succeeds(t, "mv", "--from", "files", s.path("directory-link/target"), "target")
		expectFile(t, "target", "sandbox\n", 0o644)
		succeeds(t, "mv", "--to", "files", "target", s.path("directory-link/new"))
		if got := s.exec(t, "files", "cat new"); got != "sandbox" {
			t.Errorf("got the content %q", got)
		}
		expectFile(t, s.path("target"), "host", 0o600)
		expectMissing(t, s.path("new"))
	})

	t.Run("interrupt", func(t *testing.T) {
		writeFile(t, "large", "")
		if err := os.Truncate("large", 1<<40); err != nil { // It does not need any space, but its copy would do so.
			t.Fatal(err)
		}
		directory, err := os.MkdirTemp("/dev/shm", "pallium-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(directory) })
		for _, signals := range [][]syscall.Signal{
			{syscall.SIGINT}, {syscall.SIGTERM}, {syscall.SIGHUP}, {syscall.SIGTERM, syscall.SIGHUP}, {syscall.SIGHUP, syscall.SIGHUP}, {syscall.SIGINT, syscall.SIGTERM},
		} {
			f := startPallium(t, "mv", "large", directory)
			f.whileRunning(func() error {
				if entries, err := os.ReadDir(directory); err != nil || len(entries) == 0 {
					return fmt.Errorf("there is no incomplete copy (error: %v)", err)
				}
				return nil
			})
			f.signal(signals[0])
			if len(signals) == 1 {
				if status := f.wait(); status != 130 || f.text() != "Interrupted.\n" {
					t.Errorf("%v: got the status %d and the output %q", signals, status, f.text())
				}
			} else {
				// The second signal must not have any effect until everything has been removed, no matter when it arrives.
				for f.cmd.Process.Signal(signals[1]) == nil {
					time.Sleep(time.Millisecond / 10)
				}
				if status := f.wait(); status != 130 && status != -int(signals[1]) {
					t.Errorf("%v: got the status %d", signals, status)
				}
			}
			if entries, err := os.ReadDir(directory); err != nil || len(entries) > 0 {
				t.Errorf("%v: the files %v remain (error: %v)", signals, entries, err)
			}
			if _, err := os.Stat("large"); err != nil {
				t.Errorf("%v: %v", signals, err)
			}
		}
	})

	t.Run("host", func(t *testing.T) {
		writeFile(t, "a", "content")
		succeeds(t, "mv", "a", "b")
		expectFile(t, "b", "content", 0o600)
		expectMissing(t, "a")
	})

	t.Run("same_file", func(t *testing.T) {
		path, err := filepath.Abs("shared")
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, "content")
		pallium(t, "mv", "--to", "files", path, path).expect(t, 1, "",
			fmt.Sprintf("Error: %s and %s in the sandbox are the same file\n", path, path))
		expectFile(t, path, "content", 0o600)
	})
}

// TestFilesOfOtherUser checks that a program of another user cannot make root change, delete or reveal files of the host by
// creating links to them in the sandbox.
func TestFilesOfOtherUser(t *testing.T) {
	if os.Getuid() != 0 {
		t.Fatal("this test requires root privileges")
	}
	defer syscall.Umask(syscall.Umask(0o022))
	directory := t.TempDir()
	host, home := directory+"/host", directory+"/home"
	writeFile(t, host+"/file", "host")
	writeFile(t, host+"/secret", "secret")
	writeFile(t, home+"/own", "own")
	succeedsCommand(t, "chmod", "600", host+"/secret")
	succeedsCommand(t, "chmod", "755", directory, filepath.Dir(directory))
	succeedsCommand(t, "chown", "-R", "tester:", home)
	addProfile(t, "foreign", `{"sandbox": {"user": "tester"}, "run": {"command": ["sh", "-c", "echo ready; exec sleep 1100"]}}`)
	startWaiting(t, "foreign")
	inHome := func(script string) string {
		t.Helper()
		got := pallium(t, "exec", "foreign", "sh", "-ec", "cd "+home+"; "+script)
		if got.status != 0 || got.stderr != "" {
			t.Fatalf("the script %q has failed: %+v", script, got)
		}
		return got.stdout
	}
	inHome("ln -s ../host/file link; ln -s ../host/new dangling; ln -s ../host/secret secret; ln -s ../host directory")

	t.Chdir(t.TempDir())
	writeFile(t, "new", "new")
	writeFile(t, "tree/private", "private")
	succeedsCommand(t, "chmod", "700", "tree")
	succeedsCommand(t, "chmod", "600", "tree/private")
	for _, args := range []string{
		"cp --to foreign new " + home + "/link",
		"cp --to foreign new " + home + "/dangling",
		"cp --to foreign new " + home + "/directory",
		"cp --to foreign new " + home + "/directory/file",
		"cp -r --to foreign tree " + home + "/directory",
		"mv --to foreign new " + home + "/directory",
		"mv --to foreign tree " + home + "/directory/tree",
		"mv --to foreign new " + home + "/directory/file",
		"mv --from foreign --to foreign " + home + "/own " + home + "/directory/own",
		"mv --from foreign --to foreign " + home + "/directory/file " + home + "/stolen",
		"cp --from foreign " + home + "/secret copy",
		"cp -r --from foreign " + home + "/directory copies",
		"mv --from foreign " + home + "/directory/file moved",
	} {
		if got := pallium(t, strings.Fields(args)...); got.status != 1 || !strings.Contains(got.stderr, "permission denied") {
			t.Errorf("pallium %s: %+v", args, got)
		}
	}
	checkFile(t, host+"/file", "host")
	expectText(t, inHome("ls ../host; ls"), "file\nsecret\ndangling\ndirectory\nlink\nown\nsecret\n")
	expectText(t, inHome("ls -A | wc -l"), "5\n") // Nothing remains of a failed move.
	expectMissing(t, "copy")
	expectMissing(t, "copies/directory/secret")

	// The files of root itself do not have to be readable for the user. The copies belong to the user.
	succeeds(t, "cp", "--to", "foreign", "tree/private", home+"/file")
	succeeds(t, "cp", "-r", "--to", "foreign", "tree", home)
	succeeds(t, "mv", "--to", "foreign", "tree/private", home+"/tree/moved")
	expectMissing(t, "tree/private")
	expectText(t, inHome("stat --format '%n %U %a' file tree tree/*; cat file tree/*"),
		"file tester 600\ntree tester 700\ntree/moved tester 600\ntree/private tester 600\nprivateprivateprivate")
	// On the host, they belong to root.
	succeeds(t, "cp", "--from", "foreign", home+"/file", "back")
	expectFile(t, "back", "private", 0o600)
	succeeds(t, "mv", "--from", "foreign", home+"/tree", "tree-back")
	expectFile(t, "tree-back/moved", "private", 0o600)
	expectText(t, inHome("ls"), "dangling\ndirectory\nfile\nlink\nown\nsecret\n")
}
