package audio

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/blechschmidt/pallium/internal/netaddr"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// serverVariable contains the addresses of a daemon.
	serverVariable = "PULSE_SERVER"
	// socketName is the name of the socket in the directory of a daemon.
	socketName = "native"
	// systemSocket is that of a daemon for all users of the system.
	systemSocket = "/run/pulse/" + socketName
	// defaultPort is the TCP port of a daemon on another computer.
	defaultPort = 4713
	// cookieSize is the number of bytes with which a program proves that it belongs to the user.
	cookieSize = 256
)

// address is that of a daemon, in the format of [net.Dialer].
type address struct{ network, address string }

func (a address) isLocal() bool { return a.network == "unix" }

func (a address) String() string { return a.address }

// findAddresses returns the addresses at which the daemon of a user can be. Programs use the first one that works.
func findAddresses(env []string, owner sandbox.Account) ([]address, error) {
	if text := sysutil.Variable(env, serverVariable); text != "" {
		return parseAddresses(text, identity())
	}
	var paths []string
	if directory := sysutil.Variable(env, "PULSE_RUNTIME_PATH"); directory != "" {
		paths = append(paths, filepath.Join(directory, socketName))
	}
	if directory := sysutil.Variable(env, "XDG_RUNTIME_DIR"); directory != "" {
		paths = append(paths, filepath.Join(directory, "pulse", socketName))
	}
	paths = append(paths, filepath.Join(sandbox.RuntimeDir(owner.UID), "pulse", socketName))
	if home := sysutil.Variable(env, "HOME"); home != "" { // This is where it is if the system does not provide a directory for sockets.
		other, _ := filepath.Glob(filepath.Join(home, ".config/pulse/*-runtime", socketName)) // The pattern is valid.
		paths = append(paths, other...)
	}
	var result []address
	for _, path := range append(paths, systemSocket) {
		if a := (address{"unix", path}); !slices.Contains(result, a) {
			result = append(result, a)
		}
	}
	return result, nil
}

// identity returns the names by which an address can say that it only applies to this computer.
func identity() []string {
	var names []string
	if name, err := os.Hostname(); err == nil {
		names = append(names, name)
	}
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if content, err := os.ReadFile(path); err == nil {
			names = append(names, strings.TrimSpace(string(content)))
		}
	}
	return names
}

// parseAddresses parses a list of addresses. Those that start with the name of another computer in braces do not count.
func parseAddresses(text string, identity []string) ([]address, error) {
	var result []address
	for _, entry := range strings.Fields(text) {
		original := entry
		if rest, found := strings.CutPrefix(entry, "{"); found {
			name, other, _ := strings.Cut(rest, "}")
			if !slices.Contains(identity, name) {
				continue
			}
			entry = other
		}
		a, err := parseAddress(entry)
		if err != nil {
			return nil, fmt.Errorf("the environment variable %s contains %q, which is not the address of a server: %w", serverVariable, original, err)
		}
		result = append(result, a)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("the environment variable %s contains %q, which is not the address of a server for this computer", serverVariable, text)
	}
	return result, nil
}

// parseAddress parses the path of a socket, or the name of a computer with an optional port.
func parseAddress(text string) (address, error) {
	path, isUnix := strings.CutPrefix(text, "unix:")
	if isUnix || strings.HasPrefix(text, "/") {
		if !filepath.IsAbs(path) {
			return address{}, errors.New("the path must be absolute")
		}
		return address{"unix", path}, nil
	}
	network := "tcp"
	for _, name := range []string{"tcp", "tcp4", "tcp6"} {
		if rest, found := strings.CutPrefix(text, name+":"); found {
			network, text = name, rest
			break
		}
	}
	host, port := text, uint16(defaultPort)
	if colon := strings.LastIndexByte(text, ':'); colon > strings.LastIndexByte(text, ']') {
		number, err := netaddr.ParsePort(text[colon+1:])
		if err != nil {
			return address{}, err
		}
		host, port = text[:colon], number
	}
	if rest, found := strings.CutPrefix(host, "["); found {
		inner, end, _ := strings.Cut(rest, "]")
		if end != "" {
			return address{}, errors.New("invalid host name")
		}
		host = inner
	}
	if host == "" || strings.ContainsAny(host, "/[]") {
		return address{}, errors.New("invalid host name")
	}
	return address{network, net.JoinHostPort(host, strconv.Itoa(int(port)))}, nil
}

// readCookie returns the cookie of a user. If there is none, the daemon has to identify the user in another way.
func readCookie(env []string) []byte {
	var paths []string
	if path := sysutil.Variable(env, "PULSE_COOKIE"); path != "" {
		paths = append(paths, path)
	}
	config := sysutil.Variable(env, "XDG_CONFIG_HOME")
	home := sysutil.Variable(env, "HOME")
	if config == "" {
		config = filepath.Join(home, ".config")
	}
	for _, path := range append(paths, filepath.Join(config, "pulse/cookie"), filepath.Join(home, ".pulse-cookie")) {
		content, err := sysutil.ReadRegularFile(path, cookieSize)
		if err != nil {
			slog.Debug("cannot read a cookie for PulseAudio", "error", err)
		} else if len(content) == cookieSize {
			return content
		}
	}
	return nil
}

// server is the daemon of the user.
type server struct {
	address address
	owner   sandbox.Account
	cookie  []byte // nil if there is none
}

// findServer returns the first daemon that accepts connections of the user.
func findServer(ctx context.Context, owner sandbox.Account) (server, error) {
	env := owner.Environment(os.Environ())
	addresses, err := findAddresses(env, owner)
	if err != nil {
		return server{}, err
	}
	s := server{owner: owner}
	if err := owner.Act(func() error { s.cookie = readCookie(env); return nil }); err != nil {
		return server{}, err
	}
	var missing []string
	var problems []error
	for _, s.address = range addresses {
		err := s.check(ctx)
		if err == nil {
			return s, nil
		}
		if s.address.isLocal() && errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, s.address.String())
			continue
		}
		problems = append(problems, fmt.Errorf("cannot use the PulseAudio daemon at %s: %w", s.address, err))
	}
	if len(problems) == 0 {
		return server{}, fmt.Errorf("the PulseAudio daemon of the user is not running, because there is no socket at %s. Start it, or set "+
			"the environment variable %s to its address", strings.Join(missing, " or "), serverVariable)
	}
	return server{}, errors.Join(problems...)
}

// dial connects to the daemon.
func (s server) dial(ctx context.Context) (conn net.Conn, err error) {
	err = s.owner.Act(func() error {
		conn, err = new(net.Dialer).DialContext(ctx, s.address.network, s.address.address)
		return err
	})
	var problem *net.OpError
	if errors.As(err, &problem) { // The messages already contain the address.
		err = problem.Err
	}
	return conn, err
}

// check returns an error if the daemon does not accept the user.
func (s server) check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	conn, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	err = s.authenticate(conn)
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("it has not answered within %v", checkTimeout)
	}
	return err
}
