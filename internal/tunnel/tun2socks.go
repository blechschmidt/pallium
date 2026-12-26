package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/proxy"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// tun2socks is the name of the program that connects a TUN device with a proxy. By default, pallium does this itself.
	tun2socks = "tun2socks"
	// tun2socksMTU is the MTU of the TUN device. Without a setting of the user, the program uses the same one.
	tun2socksMTU = 1500
	// tun2socksTimeout limits how long the program needs to start.
	tun2socksTimeout = 30 * time.Second
	// tun2socksInterval is the time between two checks whether the program has started.
	tun2socksInterval = 20 * time.Millisecond

	// The files of the program after the standard ones: its configuration, and the program itself if it runs as another user.
	configFD, programFD = 3, 4

	// finishTimeout limits how long a program still passes on data at the end.
	finishTimeout = 10 * time.Second
	// stopGrace is the time that a program has to end.
	stopGrace = 2 * time.Second
)

// tun2socksCommand returns the command for the program with the given path. The caller closes the files of the command
// after its start.
//
// The username and the password of the proxy must not be part of the arguments, because all users of the host can read
// them. Therefore, the program gets a configuration file that exists only in memory.
func (c Config) tun2socksCommand(path, device string, server proxy.Server) (_ *exec.Cmd, err error) {
	config, err := sysutil.MemoryFile(tun2socks, tun2socksConfig(device, server))
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path, "--config", fmt.Sprintf("/proc/self/fd/%d", configFD))
	cmd.Dir, cmd.ExtraFiles = "/", []*os.File{config}
	if !c.Root {
		return cmd, nil
	}
	user := security.LeastPrivilegedUser()
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(user.UID), Gid: uint32(user.GID)}}
	if !isAccessible(path) {
		program, err := os.OpenFile(path, unix.O_PATH, 0)
		if err != nil {
			config.Close()
			return nil, err
		}
		cmd.Path, cmd.ExtraFiles = fmt.Sprintf("/proc/self/fd/%d", programFD), append(cmd.ExtraFiles, program)
	}
	return cmd, nil
}

// isAccessible says whether all users can run a program, because it is not in a private directory.
func isAccessible(path string) bool {
	path, err := filepath.EvalSymlinks(path)
	if err == nil {
		path, err = filepath.Abs(path)
	}
	for err == nil {
		var info os.FileInfo
		if info, err = os.Stat(path); err == nil && info.Mode()&0o001 == 0 {
			return false
		}
		if path == "/" {
			return err == nil
		}
		path = filepath.Dir(path)
	}
	return false
}

// tun2socksConfig returns the configuration of the program as YAML. With the log level info, the program would write the
// username and the password to its log.
func tun2socksConfig(device string, server proxy.Server) string {
	var config strings.Builder
	for _, setting := range [][2]string{{"device", device}, {"proxy", server.URL()}, {"loglevel", "warning"}} {
		value, err := json.Marshal(setting[1]) // YAML has the same strings.
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(&config, "%s: %s\n", setting[0], value)
	}
	return config.String()
}

// startTun2socks starts the program with the given name or path, which sends everything from a persistent TUN device to a
// proxy, and waits until it is ready. The device disappears together with the program.
func (c Config) startTun2socks(
	ctx context.Context, name string, device network.End, server proxy.Server, cleanup *sysutil.Cleanup,
) (*sysutil.Program, error) {
	path, err := sysutil.LookupTool(name, nil)
	if err != nil {
		return nil, err
	}
	slog.Debug("the hop uses an external program for its proxy", "hop", c.Index, "program", path)
	cmd, err := c.tun2socksCommand(path, device.Name, server)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, file := range cmd.ExtraFiles {
			file.Close()
		}
	}()
	program, err := sysutil.StartProgram(cmd, tun2socks, c.Set.StartHelper, c.output(), credentials(server)...)
	if err != nil {
		return nil, err
	}
	cleanup.Add(func() error {
		return network.StopRelay(program, finishTimeout, stopGrace, func(ctx context.Context) bool {
			memory := network.Memory{Server: server.Address, Reply: server.ReplySize()}
			return network.AwaitIdle(ctx, network.RelayOf(c.Set, program.PID()), memory)
		})
	})
	go func() {
		// Without the interface, programs get to know at once that there is no connection, or the traffic bypasses the hop.
		<-program.Done()
		if err := device.Remove(); err != nil {
			slog.Debug("the interface of the tunnel remains", "error", err)
		}
	}()
	ctx, cancel := context.WithTimeoutCause(ctx, tun2socksTimeout, errors.New("tun2socks has not opened its network interface in time"))
	defer cancel()
	return program, awaitReady(ctx, program, tun2socksInterval, device.InUse)
}

// credentials returns the username and the password in the form in which they are part of the URL of a proxy.
func credentials(server proxy.Server) []string {
	if u, err := url.Parse(server.URL()); err == nil && u.User != nil {
		return []string{u.User.String() + "@"}
	}
	return nil
}
