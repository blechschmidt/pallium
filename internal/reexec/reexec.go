// Package reexec starts pallium again in another role. See doc/architecture.md for the reasons.
package reexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/security"
)

const (
	// hiddenCommand is the first argument if pallium has started itself. The second one is the name of the role.
	hiddenCommand = "internal"
	// programName is the name that tools like ps show, instead of the "exe" from self.
	programName = "pallium"
	// self is the running program, even if another file has replaced it in the meantime.
	self = "/proc/self/exe"
	// firstExtraFD is the file descriptor of the first of the ExtraFiles in the new process.
	firstExtraFD = 3
)

var (
	roles = make(map[string]func(args []string) int)
	names = make(map[string]func(args []string) int)
)

// Register defines a role. The function gets the arguments from Command and returns the exit status. Call Register in
// an init function.
func Register(name string, run func(args []string) int) {
	if _, ok := roles[name]; ok {
		panic("the role " + name + " is already registered")
	}
	roles[name] = run
}

// RegisterName defines a role for processes that other programs start, which choose the arguments. In this case, the role
// depends on the name of the file, so pallium has to be mounted at a path with this name. The function gets the arguments
// and returns the exit status. Call RegisterName in an init function.
func RegisterName(name string, run func(args []string) int) {
	if _, ok := names[name]; ok {
		panic("the name " + name + " is already registered")
	}
	names[name] = run
}

// Init prepares the process. If pallium has started itself, Init runs the function of the role and does not return.
// Every program that uses the other packages has to call it first in its main function.
func Init() {
	if err := closeOnExec(); err != nil {
		exit(err)
	}
	var named func([]string) int
	if len(os.Args) > 0 {
		named = names[filepath.Base(os.Args[0])]
	}
	if named == nil && (len(os.Args) < 2 || os.Args[1] != hiddenCommand) {
		return
	}
	// The command line checks this as well, but it does not run in this case.
	if setuid, err := security.IsSetuid(); err != nil || setuid {
		exit(errors.Join(err, errors.New("internal commands are not available to a set-user-ID program")))
	}
	survivePipes()
	if named != nil {
		os.Exit(named(os.Args[1:]))
	}
	if len(os.Args) < 3 || roles[os.Args[2]] == nil {
		exit(fmt.Errorf("unknown internal command: %q", os.Args[2:]))
	}
	os.WriteFile("/proc/self/comm", []byte(programName), 0) // This only makes the output of ps more readable.
	os.Exit(roles[os.Args[2]](os.Args[3:]))
}

// survivePipes makes sure that the process does not end if nobody can read its messages any more, for example because the
// user has closed the terminal. Otherwise, Go would end it when it writes the next one, so nothing would clean up. In
// contrast to an ignored signal, other programs do not inherit this.
func survivePipes() { signal.Notify(make(chan os.Signal, 1), unix.SIGPIPE) }

func exit(err error) {
	fmt.Fprintln(os.Stderr, "Error:", err)
	os.Exit(1)
}

// closeOnExec makes sure that programs do not inherit files by accident. Go opens all files in this way, but the process
// can have got others when it was started.
func closeOnExec() error {
	err := unix.CloseRange(firstExtraFD, ^uint(0)>>1, unix.CLOSE_RANGE_CLOEXEC)
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) {
		return err
	}
	entries, err := os.ReadDir("/proc/self/fd") // for Linux before 5.11
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if fd, err := strconv.Atoi(entry.Name()); err == nil && fd >= firstExtraFD {
			unix.CloseOnExec(fd)
		}
	}
	return nil
}

// Command returns a command that starts pallium in the given role. Other users can see the arguments. Use a connection
// from ipc.Pair for everything else.
func Command(name string, args ...string) *exec.Cmd {
	return CommandContext(context.Background(), name, args...)
}

// CommandContext is similar to Command. The process is killed when the context is cancelled.
func CommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, self)
	cmd.Args = append([]string{programName, hiddenCommand, name}, args...)
	return cmd
}

// SealedCommand is similar to Command, but for processes that untrusted programs can control. Those can write to the
// executable file through /proc/<pid>/exe if the current user can, even if the file is not visible to them. In that
// case, the new process runs a copy in memory that nobody can change.
//
// The files are the ExtraFiles of the command. Close the result after the start of the process.
func SealedCommand(name string, files ...*os.File) (*exec.Cmd, error) {
	cmd := Command(name)
	cmd.ExtraFiles = files
	executable, err := os.Open(self)
	if err != nil {
		return nil, fmt.Errorf("cannot open the pallium executable: %w", err)
	}
	defer executable.Close()
	changeable, err := isChangeable(executable)
	if err != nil {
		return nil, fmt.Errorf("cannot determine who can change the pallium executable: %w", err)
	}
	if changeable {
		file, err := sealedExecutable()
		if err != nil {
			return nil, err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
		cmd.Path = "/proc/self/fd/" + strconv.Itoa(firstExtraFD+len(cmd.ExtraFiles)-1)
	}
	return cmd, nil
}

// Executable returns a path at which every user can start pallium. It is only valid until the start of the process.
func Executable() (string, error) {
	if usable, err := isForOthers(); err != nil || usable {
		return self, err
	}
	file, err := sealedExecutable()
	if err != nil {
		return "", err
	}
	return "/proc/self/fd/" + strconv.Itoa(int(file.Fd())), nil
}

// isForOthers says whether all users can execute the file of pallium.
func isForOthers() (bool, error) {
	info, err := os.Stat(self)
	if err != nil {
		return false, fmt.Errorf("cannot determine the permissions of the pallium executable: %w", err)
	}
	const byOthers = 0o001
	return info.Mode()&byOthers != 0, nil
}

// RunAs makes a command from this package run as another user, with only the given capabilities. This requires root
// privileges. If the user cannot execute the file of pallium, the new process runs a copy in memory.
func RunAs(cmd *exec.Cmd, user security.User, capabilities ...uintptr) error {
	usable, err := isForOthers()
	if err != nil {
		return err
	}
	if !usable {
		file, err := sealedExecutable()
		if err != nil {
			return err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
		cmd.Path = "/proc/self/fd/" + strconv.Itoa(firstExtraFD+len(cmd.ExtraFiles)-1)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(user.UID), Gid: uint32(user.GID)}, AmbientCaps: capabilities,
	}
	return nil
}

// isChangeable says whether the current user can write to a file or give themselves the permission to do so.
func isChangeable(file *os.File) (bool, error) {
	if seals, err := unix.FcntlInt(file.Fd(), unix.F_GET_SEALS, 0); err == nil && seals&unix.F_SEAL_WRITE != 0 {
		return false, nil
	}
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if int(info.Sys().(*syscall.Stat_t).Uid) == os.Getuid() {
		return true, nil
	}
	err = unix.Access("/proc/self/fd/"+strconv.Itoa(int(file.Fd())), unix.W_OK)
	switch {
	case err == nil, errors.Is(err, unix.ETXTBSY): // The file can be changed as soon as the program has ended.
		return true, nil
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM), errors.Is(err, unix.EROFS):
		return false, nil
	default:
		return false, err
	}
}

// sealedExecutable returns a copy of the running program in memory that nobody can change.
var sealedExecutable = sync.OnceValues(func() (*os.File, error) {
	file, err := copyExecutable()
	if err != nil {
		return nil, fmt.Errorf("cannot copy the pallium executable to memory, which is necessary because the current user "+
			"can change it. Install pallium as root: %w", err)
	}
	return file, nil
})

func copyExecutable() (_ *os.File, err error) {
	source, err := os.Open(self)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	const flags = unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	fd, err := unix.MemfdCreate(programName, flags|unix.MFD_EXEC)
	if errors.Is(err, unix.EINVAL) { // Linux before 6.3 does not know MFD_EXEC, because all such files are executable.
		fd, err = unix.MemfdCreate(programName, flags)
	}
	if err != nil {
		return nil, err
	}
	copied := os.NewFile(uintptr(fd), filepath.Join("memory", programName))
	defer func() {
		if err != nil {
			copied.Close()
		}
	}()
	if _, err := io.Copy(copied, source); err != nil {
		return nil, err
	}
	const seals = unix.F_SEAL_WRITE | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		return nil, err
	}
	return copied, nil
}
