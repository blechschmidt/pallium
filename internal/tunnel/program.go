package tunnel

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// programInterval is the time between two checks whether a program is ready.
	programInterval = 50 * time.Millisecond
	// dataDirectory is where a program of the hop can keep its files.
	dataDirectory = "/etc/pallium-data"
)

// hopProgram is a program in the namespaces of a hop that must not end before the session.
type hopProgram struct {
	*netns.Process
	name   string
	output *sysutil.Output
	// advice tells the user how the program can have ended without an error. It is empty if there is no typical reason.
	advice string
	// patience is the time that the program can need to pass on more data, although it does not make any progress. If it is
	// zero, this is the usual time.
	patience time.Duration
	// settling is the time that other computers need to pass on what the program has sent. They only do so while it runs.
	settling time.Duration
}

// startProgram starts a program in the namespaces of the hop. The name is for messages. The output and the file for it come
// from [sysutil.NewOutput].
func (c Config) startProgram(
	ctx context.Context, name string, program netns.Program, output *sysutil.Output, file *os.File,
) (*hopProgram, error) {
	program.Stdout, program.Stderr = file, file
	process, err := c.Set.Start(ctx, program)
	if err != nil {
		return nil, err
	}
	return &hopProgram{Process: process, name: name, output: output}, nil
}

// Wait waits until the program has ended, and returns the reason. It never returns nil.
func (p *hopProgram) Wait() error {
	status, err := p.Process.Wait()
	switch {
	case err != nil:
	case status.Signaled():
		err = fmt.Errorf("signal: %v", status.Signal())
	case status.ExitStatus() != 0:
		err = fmt.Errorf("exit status %d", status.ExitStatus())
	}
	return p.output.Explain(p.name, err, p.advice)
}

// awaitIdle waits until the program and other computers have passed on the data of the programs of the user, which have
// already ended. The port is the one at which it accepts their connections.
func (c Config) awaitIdle(p *hopProgram, port uint16) {
	select {
	case <-p.Done():
		return
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), finishTimeout)
	defer cancel()
	if !network.AwaitIdle(ctx, c.programs(), network.Memory{Port: port, Patience: p.patience}) {
		slog.Warn("Servers have not received everything that the programs have sent.", "program", p.name)
	}
	if p.settling > 0 {
		if err := network.AwaitSettling(c.programs(), p.settling); err != nil {
			slog.Debug("The last data of the programs can be lost.", "error", err)
		}
	}
}

// programs returns all programs in the namespaces of the hop as a relay.
func (c Config) programs() network.Relay { return network.Relay{Space: c.Set, PIDs: c.Set.Programs} }

// account is the user who runs a program, and the environment of the program.
type account struct {
	user *netns.User // nil stands for root
	env  []string
}

// currentAccount returns the user who has started the session.
func (c Config) currentAccount() account {
	a := account{env: os.Environ()}
	if !c.Root {
		a.user = &netns.User{UID: c.User.UID, GID: c.User.GID}
	}
	return a
}

// nobody returns the user without any privileges, who has no home directory. This requires root privileges.
func nobody() account {
	user := security.LeastPrivilegedUser()
	return account{
		user: &netns.User{UID: user.UID, GID: user.GID},
		env:  append(homelessEnvironment(), "USER=nobody", "LOGNAME=nobody"),
	}
}

// homelessEnvironment returns the environment for a user without a home directory and without privileges. It lacks most
// variables of root, because they can contain secrets.
func homelessEnvironment() []string {
	result := []string{"HOME=/nonexistent"}
	for _, name := range []string{"PATH", "LD_LIBRARY_PATH", "TZ"} {
		if value, ok := os.LookupEnv(name); ok {
			result = append(result, name+"="+value)
		}
	}
	return result
}

// accountOf returns another user of the system. This requires root privileges.
func accountOf(name string) (account, error) {
	entry, err := user.Lookup(name)
	if err != nil {
		return account{}, fmt.Errorf("cannot find the user %q: %w", name, err)
	}
	ids := []string{entry.Uid, entry.Gid}
	groups, err := entry.GroupIds()
	if err != nil {
		return account{}, fmt.Errorf("cannot determine the groups of the user %q: %w", name, err)
	}
	numbers := make([]int, 0, len(ids)+len(groups))
	for _, id := range append(ids, groups...) {
		number, err := strconv.Atoi(id)
		if err != nil {
			return account{}, fmt.Errorf("the user %q has the invalid ID %q", name, id)
		}
		numbers = append(numbers, number)
	}
	return account{
		user: &netns.User{UID: numbers[0], GID: numbers[1], Groups: numbers[2:]},
		env:  setVariables(os.Environ(), "HOME="+entry.HomeDir, "USER="+entry.Username, "LOGNAME="+entry.Username),
	}, nil
}

// setVariables returns an environment in which the given variables have replaced those with the same names.
func setVariables(env []string, variables ...string) []string {
	result := slices.Clone(env)
	for _, variable := range variables {
		name := variable[:strings.Index(variable, "=")+1]
		result = slices.DeleteFunc(result, func(other string) bool { return strings.HasPrefix(other, name) })
		result = append(result, variable)
	}
	return result
}

// privateDirectory returns an empty directory that only the given user can access. It exists only in memory, and only in the
// namespaces of the hop, so nothing remains of it.
func (c Config) privateDirectory(ctx context.Context, a account) (string, error) {
	options := map[string]string{"mode": "0700"}
	if c.Root && a.user != nil {
		options["uid"], options["gid"] = strconv.Itoa(a.user.UID), strconv.Itoa(a.user.GID)
	}
	return dataDirectory, c.Set.Mount(ctx, []netns.Mount{{
		Source: "pallium", Target: dataDirectory, Type: "tmpfs", Flags: unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC,
		Options: options,
	}})
}

// workingDirectory returns the directory in which the user has started pallium, because arguments of a program can be
// relative to it. If the program must not use it, the result is the root directory.
func (c Config) workingDirectory(a account) string {
	directory, err := os.Getwd()
	if err != nil || c.Root && a.user != nil && !mayExecute(directory, *a.user) {
		return "/"
	}
	return directory
}

// mayExecute says whether a user has access to a directory, or may execute a file.
func mayExecute(path string, user netns.User) bool {
	if user.UID == 0 {
		return true
	}
	path, err := filepath.EvalSymlinks(path)
	if err == nil {
		path, err = filepath.Abs(path)
	}
	for err == nil {
		var info os.FileInfo
		if info, err = os.Stat(path); err != nil {
			break
		}
		if !mayUse(info, user) {
			return false
		}
		if path == "/" {
			return true
		}
		path = filepath.Dir(path)
	}
	return false
}

// mayUse does the same for a single file or directory, regardless of where it is.
func mayUse(info os.FileInfo, user netns.User) bool {
	permission := os.FileMode(0o001)
	owner := info.Sys().(*syscall.Stat_t)
	if int(owner.Uid) == user.UID {
		permission = 0o100
	} else if int(owner.Gid) == user.GID || slices.Contains(user.Groups, int(owner.Gid)) {
		permission = 0o010
	}
	return user.UID == 0 || info.Mode()&permission != 0
}
