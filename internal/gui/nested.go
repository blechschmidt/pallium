package gui

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// interval is the time between two attempts to connect to the nested server.
	interval = 100 * time.Millisecond
	// serverTimeout limits the start of the server. On a slow computer that is busy, it can take a minute.
	serverTimeout = 2 * time.Minute
	// clientTimeout is the time after which the programs start, although the client has not said that it shows windows.
	clientTimeout = 30 * time.Second
	// clientGrace is the time that the client has to end.
	clientGrace = 5 * time.Second
	// cookieSize is the usual size of a cookie.
	cookieSize = 16
	// explanationLimit is the number of bytes of the output that explain why a running program has ended.
	explanationLimit = 512
)

// nested is an X server that only the programs of a session use. Xpra consists of two parts: its server runs the X server in
// namespaces of its own, and passes on the content of the windows. Its client shows them on the display of the user.
//
// The programs could attack the server, which therefore has access neither to the network nor to the files of the user.
type nested struct {
	*Display
	path   string // of Xpra
	outer  display
	cookie []byte // for the display of the user
	socket string // of the nested server, see pin
	server *serverProgram
	client *sysutil.Program // nil until it has started
	// available says that the X server accepts connections, and attached that windows appear on the display of the user.
	available, attached step
}

// step is a part of the start for which others can wait.
type step struct {
	done chan struct{}
	err  error // valid when done is closed
}

func newStep() step { return step{done: make(chan struct{})} }

func (s *step) end(err error) {
	s.err = err
	close(s.done)
}

func (s *step) wait(ctx context.Context) error {
	select {
	case <-s.done:
		return s.err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// nest starts a nested X server in the background.
func (d *Display) nest(ctx context.Context, cleanup *sysutil.Cleanup) error {
	path, err := sysutil.LookupTool(Program, d.Tools)
	if err != nil {
		return err
	}
	n := &nested{Display: d, path: path, available: newStep(), attached: newStep()}
	if n.outer, n.cookie, err = d.userDisplay(ctx, cleanup); err != nil {
		return err
	}
	d.nested = n

	cookie := make([]byte, cookieSize)
	rand.Read(cookie)
	inner := display{number: n.outer.number} // Programs find the server where they would find the one of the user.
	files, err := n.createFiles(cookie)
	if err != nil {
		return err
	}
	n.socket = filepath.Join(n.directory, pinnedName)
	if err := d.provide(ctx, inner, n.socket, cookie, cleanup); err != nil {
		return err
	}
	if err := n.startServer(ctx, inner, files, cleanup); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	cleanup.Add(func() error {
		cancel()
		<-finished
		n.server.Signal(unix.SIGKILL) // Nobody needs anything that it could still do.
		if n.client == nil {
			return nil
		}
		return n.client.Stop(clientGrace)
	})
	go func() {
		defer close(finished)
		n.run(ctx, display{path: filepath.Join(files.sockets, filepath.Base(inner.socket()))}, cookie, files)
	}()
	return nil
}

// run waits until the server is available, starts the client, and tells the user if one of them ends before the session.
func (n *nested) run(ctx context.Context, inner display, cookie []byte, files files) {
	start := time.Now()
	err := n.awaitServer(ctx, func() bool { return try(ctx, inner, cookie) == nil })
	if err == nil {
		err = pin(inner.path, n.socket)
	}
	slog.Debug("the nested X server has started", "after", time.Since(start), "error", err)
	n.available.end(err)
	if err == nil {
		err = n.attach(ctx, files)
		slog.Debug("the client of Xpra has started", "after", time.Since(start), "error", err)
	}
	n.attached.end(err)
	if err != nil {
		return
	}
	n.server.output.Limit(explanationLimit)
	n.client.Limit(explanationLimit)
	var reason error
	select {
	case <-ctx.Done():
		return
	case <-n.server.Done():
		reason = n.server.Wait()
	case <-n.client.Done():
		reason = n.client.Wait()
	}
	if ctx.Err() == nil {
		slog.Error("Programs cannot show windows any more.", "reason", reason)
	}
}

// pin gives a socket a second path. Its creator can replace the first one at any time, even by a symbolic link to another file. If
// the mounts used that path, programs could get access to this file.
func pin(socket, path string) error {
	if err := os.Link(socket, path); err != nil { // This does not follow a symbolic link.
		return err
	}
	info, err := os.Lstat(path)
	if err == nil && info.Mode().Type() != fs.ModeSocket {
		err = fmt.Errorf("%s is not a socket", socket)
	}
	return err
}

// awaitServer waits until the function returns true. The server must not end before.
func (n *nested) awaitServer(ctx context.Context, isReady func() bool) error {
	ctx, cancel := context.WithTimeout(ctx, serverTimeout)
	defer cancel()
	err := sysutil.AwaitReady(ctx, n.server, interval, func() (bool, error) { return isReady(), nil })
	if errors.Is(err, context.DeadlineExceeded) {
		return n.server.output.Describe(fmt.Sprintf("Xpra has not started within %v", serverTimeout))
	}
	return err
}

// serverProgram is the server of Xpra, which runs in namespaces.
type serverProgram struct {
	*netns.Process
	output *sysutil.Output
}

// Wait implements [sysutil.Background].
func (p *serverProgram) Wait() error {
	status, err := p.Process.Wait()
	if err == nil {
		err = sysutil.StatusError(status)
	}
	return p.output.Explain("The server of Xpra", err, "")
}

// serverAccount returns the user who runs the server. It has a home directory that exists only in the namespaces.
func (n *nested) serverAccount() sandbox.Account {
	const name = "xpra"
	user := security.User{UID: n.Owner.UID, GID: n.Owner.GID}
	if n.Root && user.UID == 0 {
		user = security.TemporaryUser()
	}
	account := sandbox.Account{
		Name: name, Home: "/home/" + name, OwnFiles: true, UID: user.UID, GID: user.GID, Shell: "/bin/sh",
		RuntimeDir: sandbox.RuntimeDir(user.UID),
	}
	if n.Root {
		account.User = &netns.User{UID: user.UID, GID: user.GID}
	}
	return account
}

// startServer starts the server of Xpra, which in turn starts an X server.
func (n *nested) startServer(ctx context.Context, inner display, files files, cleanup *sysutil.Cleanup) error {
	account := files.server
	settings := config.Sandbox{VirtualUser: &config.VirtualUser{Name: config.TemporaryUser, NoSkeleton: true}, Hostname: "pallium"}
	path, err := filepath.EvalSymlinks(n.path)
	if err != nil {
		return err
	}
	directory, err := installation(path, sysutil.Variable(n.Owner.Environment(os.Environ()), "HOME"))
	if err != nil {
		return err
	}
	settings.Paths = &config.Paths{Mode: config.PathModeAppend, Whitelist: []string{directory}} // Usually, it is available anyway.
	restrictions, err := sandbox.New(ctx, sandbox.Settings{Config: settings, Root: n.Root, Account: account})
	if err != nil {
		return err
	}
	cleanup.Add(func() error { restrictions.Close(); return nil })

	namespaces := netns.Config{UserNamespace: !n.Root, EtcDir: files.etc, RuntimeDir: n.RuntimeDir, Hostname: settings.Hostname}
	restrictions.Configure(&namespaces)
	namespaces.Mounts = append(namespaces.Mounts, files.serverMounts()...)
	set, err := netns.Create(ctx, namespaces)
	if err != nil {
		return err
	}
	cleanup.Add(set.Close)

	output, file, err := sysutil.NewOutput(debugOutput())
	if err != nil {
		return err
	}
	defer file.Close()
	process, err := set.Start(ctx, netns.Program{
		Args: []string{path, "start", inner.String(), "--daemon=no", "--attach=no"},
		Env:  serverEnvironment(account), Dir: account.Home, User: &netns.User{UID: account.UID, GID: account.GID},
		Stdout: file, Stderr: file,
	})
	if err != nil {
		return fmt.Errorf("cannot start Xpra: %w", err)
	}
	cleanup.Add(process.Close)
	n.server = &serverProgram{process, output}
	return nil
}

// installation returns the directory with all files of Xpra, whose path must not contain a link. The server gets access to it. If other
// files of the user can be there as well, this is an error.
func installation(path, home string) (string, error) {
	for _, store := range []string{"/nix/store", "/gnu/store"} { // There, every library has a directory of its own.
		if strings.HasPrefix(path, store+"/") {
			return store, nil
		}
	}
	directory := filepath.Dir(path)
	if parent := filepath.Dir(directory); filepath.Base(directory) == "bin" && parent != "/" {
		directory = parent
	}
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	isShared := directory == "/" || directory == filepath.Join(home, ".local") || strings.HasPrefix(home+"/", directory+"/")
	if isShared && directory != "/usr" {
		return "", fmt.Errorf("the directory %s contains Xpra together with other files, to which the X server must not have access. Install Xpra "+
			"in a directory of its own", directory)
	}
	return directory, nil
}

// attach starts the client of Xpra on the host, and waits until it shows windows.
func (n *nested) attach(ctx context.Context, files files) error {
	socket := display{path: filepath.Join(files.private, socketName)}
	err := n.awaitServer(ctx, func() bool { // The file already exists before the server accepts connections.
		conn, err := dial(ctx, socket)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	if err != nil {
		return err
	}
	directory, err := os.Open(n.directory)
	if err != nil {
		return err
	}
	defer directory.Close()
	cmd := exec.Command(n.path, "attach", "socket://"+clientSocket)
	cmd.Env, cmd.Dir, cmd.ExtraFiles = n.clientEnvironment(files), "/", []*os.File{directory}
	cmd.SysProcAttr = new(syscall.SysProcAttr)
	n.Owner.SetIdentity(cmd.SysProcAttr, n.Root)
	output := newDetector(attachedMessage, debugOutput())
	if n.client, err = sysutil.StartProgram(cmd, "The client of Xpra", sysutil.Start, output); err != nil {
		return fmt.Errorf("cannot start Xpra: %w", err)
	}
	select {
	case <-output.found:
		return nil
	case <-n.client.Done():
		return n.client.Wait()
	case <-n.server.Done():
		return n.server.Wait()
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-time.After(clientTimeout):
		slog.Debug("the client of Xpra has not said that it shows windows")
		return nil
	}
}

// debugOutput returns the writer for the output of Xpra, which only matters if something is wrong.
func debugOutput() io.Writer {
	if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		return os.Stderr
	}
	return io.Discard
}

// detector is a writer that notices a text.
type detector struct {
	text  []byte
	found chan struct{} // closed as soon as somebody has written the text
	next  io.Writer     // gets everything

	once sync.Once
	last []byte // the end of what has been written, because it can contain the beginning of the text
}

func newDetector(text string, next io.Writer) *detector {
	return &detector{text: []byte(text), found: make(chan struct{}), next: next}
}

func (d *detector) Write(data []byte) (int, error) {
	d.last = append(d.last, data...)
	if bytes.Contains(d.last, d.text) {
		d.once.Do(func() { close(d.found) })
	}
	d.last = bytes.Clone(d.last[max(0, len(d.last)-len(d.text)+1):])
	return d.next.Write(data)
}
