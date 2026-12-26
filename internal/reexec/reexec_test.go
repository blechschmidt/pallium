package reexec

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/ipc"
)

func TestMain(m *testing.M) {
	Init()
	os.Exit(m.Run())
}

func init() {
	Register("test-describe", func(args []string) int {
		comm, _ := os.ReadFile("/proc/self/comm")
		fmt.Printf("%q %q %s", os.Args, args, comm)
		return 7
	})
	RegisterName("test-named", func(args []string) int {
		fmt.Printf("%q", args)
		return 8
	})
	Register("test-files", func([]string) int {
		// A program must not inherit the files of this process, whatever their origin.
		out, err := exec.Command("sh", "-c", "ls /proc/$$/fd").CombinedOutput()
		fmt.Printf("%s %v", strings.Fields(string(out)), err)
		return 0
	})
	Register("test-pipes", func([]string) int {
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			return 1
		}
		fmt.Fprintln(os.Stderr, "Nobody reads this.")
		fmt.Println("the process continues")
		// Other programs still end in this case.
		cmd := exec.Command("sh", "-c", "kill -s PIPE $$")
		fmt.Println(cmd.Run())
		return 0
	})
	Register("test-executable", func([]string) int {
		path, err := Executable()
		if err != nil {
			fmt.Println(err)
			return 1
		}
		cmd := &exec.Cmd{Path: path, Args: []string{programName, hiddenCommand, "test-describe"}, Stdout: os.Stdout}
		cmd.Run()
		fmt.Print(path)
		return 0
	})
	Register("test-sealed", func([]string) int {
		if err := checkSealed(); err != nil {
			fmt.Println(err)
			return 1
		}
		return 0
	})
}

func TestCommand(t *testing.T) {
	out, err := Command("test-describe", "a", "b c").CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Errorf("got the error %v, want the exit status 7", err)
	}
	want := `["pallium" "internal" "test-describe" "a" "b c"] ["a" "b c"] pallium` + "\n"
	if string(out) != want {
		t.Errorf("got %s, want %s", out, want)
	}
}

// TestNamedRole checks that the arguments have no influence on the role, because another program chooses them.
func TestNamedRole(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"/etc/test-named", "a", "b c"}, `["a" "b c"]`},
		{[]string{"test-named"}, `[]`},
		{[]string{"/etc/test-named", "internal", "test-describe"}, `["internal" "test-describe"]`},
	} {
		out, err := (&exec.Cmd{Path: self, Args: test.args}).Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 8 || string(out) != test.want {
			t.Errorf("%q: got %s (%v), want %s and the exit status 8", test.args, out, err, test.want)
		}
	}
}

func TestUnknownRole(t *testing.T) {
	for _, test := range []struct{ args, want string }{
		{"internal unknown", `Error: unknown internal command: ["unknown"]`},
		{"internal", `Error: unknown internal command: []`},
	} {
		cmd := &exec.Cmd{Path: self, Args: append([]string{programName}, strings.Fields(test.args)...)}
		out, err := cmd.CombinedOutput()
		if want := test.want + "\n"; err == nil || string(out) != want {
			t.Errorf("pallium %s: got %q (%v), want %q", test.args, out, err, want)
		}
	}
}

func TestFilesAreNotInherited(t *testing.T) {
	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cmd := Command("test-files")
	cmd.ExtraFiles = []*os.File{file, file, file}
	// ls does not open further files at a number below that of the directory, so that is one more than the standard ones.
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != "[0 1 2] <nil>" {
		t.Errorf("got %q (%v), want only the standard files", out, err)
	}
}

// TestClosedPipe checks that a process does not end if nobody reads its messages any more.
func TestClosedPipe(t *testing.T) {
	cmd := Command("test-pipes")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	messages, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	cmd.Stdout = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	messages.Close()
	input.Close()
	if err := cmd.Wait(); err != nil || output.String() != "the process continues\nsignal: broken pipe\n" {
		t.Errorf("got %q and the error %v", output.String(), err)
	}
}

// checkSealed runs in the new process. It behaves like a program that wants to change pallium.
func checkSealed() error {
	conn, err := ipc.Inherited()
	if err != nil {
		return err
	}
	if _, err := conn.Receive(new(string), 0); err != nil {
		return err
	}
	link, err := os.Readlink(self)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(link, "/memfd:pallium") {
		return fmt.Errorf("the process runs %s, not a copy", link)
	}
	if file, err := os.OpenFile(self, os.O_RDWR, 0); err == nil {
		if _, err := file.WriteString("x"); err == nil {
			return errors.New("the copy can be changed")
		}
		if err := file.Truncate(0); err == nil {
			return errors.New("the copy can be truncated")
		}
	}
	// The process can start pallium again without another copy.
	executable, err := os.Open(self)
	if err != nil {
		return err
	}
	if changeable, err := isChangeable(executable); changeable || err != nil {
		return fmt.Errorf("the copy is considered changeable (%v)", err)
	}
	out, err := Command("test-describe").Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 || !bytes.HasPrefix(out, []byte(`["pallium"`)) {
		return fmt.Errorf("got %q (%v) from a process that the copy has started", out, err)
	}
	return nil
}

func TestSealedCommand(t *testing.T) {
	// The test itself belongs to the current user, so there has to be a copy.
	for range 2 {
		conn, file, err := ipc.Pair()
		if err != nil {
			t.Fatal(err)
		}
		cmd, err := SealedCommand("test-sealed", file)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err := conn.Send("message"); err != nil {
			t.Fatal(err)
		}
		if out, err := cmd.Output(); err != nil {
			t.Errorf("%s (%v)", out, err)
		}
		file.Close()
		conn.Close()
	}
}

func TestExecutable(t *testing.T) {
	content, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	const description = `["pallium" "internal" "test-describe"] [] `
	for mode, want := range map[os.FileMode]string{0o755: self, 0o750: "/proc/self/fd/"} {
		path := filepath.Join(t.TempDir(), "pallium")
		if err := errors.Join(os.WriteFile(path, content, 0o700), os.Chmod(path, mode)); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(path, hiddenCommand, "test-executable").Output()
		started, executable, _ := strings.Cut(string(out), "\n")
		if err != nil || !strings.HasPrefix(started, description) || !strings.HasPrefix(executable, want) {
			t.Errorf("mode %v: got %q (%v), want that %s starts pallium", mode, out, err, want)
		}
	}
}

func TestIsChangeable(t *testing.T) {
	own := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(own, nil, 0o400); err != nil { // The owner can change the permissions.
		t.Fatal(err)
	}
	for path, want := range map[string]bool{own: true, "/dev/null": true, "/proc/version": os.Getuid() == 0, "/etc/passwd": os.Getuid() == 0} {
		file, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue // /proc can be restricted.
		}
		if err != nil {
			t.Fatal(err)
		}
		if got, err := isChangeable(file); err != nil || got != want {
			t.Errorf("%s: got (%v, %v), want %v", path, got, err, want)
		}
		file.Close()
	}
}

func TestCopyExecutable(t *testing.T) {
	copied, err := copyExecutable()
	if err != nil {
		t.Fatal(err)
	}
	defer copied.Close()
	want, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := copied.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(copied); err != nil || !bytes.Equal(got, want) {
		t.Errorf("the copy with %d bytes differs from the program with %d bytes (%v)", len(got), len(want), err)
	}
	if _, err := copied.WriteAt([]byte("x"), 0); !errors.Is(err, unix.EPERM) {
		t.Errorf("got the error %v when writing to the copy, want %v", err, unix.EPERM)
	}
}
