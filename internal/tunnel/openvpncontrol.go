package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/supervisor"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// openVPNAuth is the type of the credentials for the server. Other types are, for example, that for a private key.
	openVPNAuth       = "Auth"
	openVPNPrivateKey = "Private Key"
	// maxOpenVPNArgument is the length of the longest argument of a command, before quoting. If one is longer, openvpn repeats its
	// beginning in the error message, which other users could then see.
	maxOpenVPNArgument = 256
	// openVPNCloseTimeout limits how long the last messages of openvpn can take to arrive after its end.
	openVPNCloseTimeout = time.Second
)

// errNoAnswer means that a program needs to know something that only the user knows, but nobody can ask them.
var errNoAnswer = errors.New("the user cannot answer any question")

// openVPNControl is the connection through which pallium controls openvpn. pallium accepts the connection, and openvpn ends
// as soon as it is closed. See doc/management-notes.txt in the source code of openvpn.
type openVPNControl struct {
	hop *hops.OpenVPN
	log *slog.Logger // for what the user should know later, for example about interruptions
	// ask asks the user, but only until the context ends. It is nil if this is not possible.
	ask     supervisor.Asker
	ctx     context.Context
	stopAsk context.CancelFunc
	asking  atomic.Bool
	// flush shows the user what openvpn has written before a question.
	flush func()

	listener net.Listener
	// done is closed when there will be no more messages.
	done chan struct{}
	// connections gets a value when openvpn has connected with the server.
	connections chan struct{}

	// The following fields belong to the goroutine that handles the messages.

	credentials map[string]*openVPNCredentials // by their type
	variables   []string                       // of the network interface, as far as they have arrived
	isUp        bool                           // whether the variables belong to a new interface, and not to one that disappears
	lost        bool                           // whether the connection is interrupted

	mu sync.Mutex // protects the following fields
	// conn is the connection, as soon as it exists.
	conn   net.Conn
	closed bool
	// environment contains the variables since there is a connection to the server. They describe the network interface.
	environment []string
	// rejection is the last reason why the credentials were wrong, as long as there has been no connection since then.
	rejection error
	// err is the reason why the hop cannot work.
	err error
}

// openVPNCredentials is what openvpn can ask for.
type openVPNCredentials struct {
	username, password *string // nil as long as they are not known
	// rejection is the reason why they are wrong, if this is known.
	rejection error
	// isDoubtful says that they have been rejected once since the last connection, for which they were right.
	isDoubtful bool
}

// controlOpenVPN starts to wait for the connection of openvpn, and returns the path of the socket in the namespaces of the
// hop, where only root can reach it. The user can answer questions until the context ends, and sees the given output before.
// Close the result.
func (c Config) controlOpenVPN(
	ctx context.Context, hop *hops.OpenVPN, output *sysutil.Output,
) (*openVPNControl, string, error) {
	directory, err := c.privateDirectory(ctx, account{})
	if err != nil {
		return nil, "", err
	}
	path := directory + "/openvpn"
	root, err := c.Set.OpenRoot()
	if err != nil {
		return nil, "", err
	}
	defer root.Close()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("/proc/self/fd/%d%s", root.Fd(), path), Net: "unix"})
	if err != nil {
		return nil, "", fmt.Errorf("cannot wait for the control connection of openvpn: %w", err)
	}
	listener.SetUnlinkOnClose(false) // The number of the file can have another meaning by then.
	o := c.newOpenVPNControl(ctx, hop)
	o.flush, o.listener = output.Flush, listener
	go o.accept()
	return o, path, nil
}

func (c Config) newOpenVPNControl(ctx context.Context, hop *hops.OpenVPN) *openVPNControl {
	o := &openVPNControl{
		hop: hop, log: slog.With("hop", c.Index), ask: c.Ask, done: make(chan struct{}), connections: make(chan struct{}, 1),
		credentials: make(map[string]*openVPNCredentials),
	}
	if c.Quiet {
		o.log = slog.New(slog.DiscardHandler)
	}
	o.ctx, o.stopAsk = context.WithCancel(ctx)
	return o
}

// close closes the connection, so openvpn ends.
func (o *openVPNControl) close() error {
	o.stopAsk()
	o.listener.Close()
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	if o.conn != nil {
		o.conn.Close()
	}
	return nil
}

// tunnel returns the environment variables with which openvpn describes its network interface. The result is nil until
// openvpn is connected with the server. An error means that this will not happen any more.
func (o *openVPNControl) tunnel() ([]string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.environment, o.err
}

// awaitConnection waits until openvpn has connected with the server since the last call. It returns false after the end of
// openvpn.
func (o *openVPNControl) awaitConnection() bool {
	select {
	case <-o.connections:
		return true
	case <-o.done:
		return false
	}
}

// problem returns the reason why openvpn cannot connect to the server, as far as the messages reveal it.
func (o *openVPNControl) problem() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return o.err
	}
	return o.rejection
}

// lastProblem does the same after the end of openvpn, when the last messages may still be on their way.
func (o *openVPNControl) lastProblem() error {
	o.stopAsk()        // Nobody needs the answer to a question any more.
	o.listener.Close() // It can be that openvpn has ended before it has connected.
	select {
	case <-o.done:
	case <-time.After(openVPNCloseTimeout):
	}
	return o.problem()
}

// accept waits for the connection and handles all messages.
func (o *openVPNControl) accept() {
	conn, err := o.listener.Accept()
	o.listener.Close() // Nobody else has to connect.
	if err != nil {
		close(o.done)
		return
	}
	o.serve(conn)
}

// serve handles all messages of openvpn.
func (o *openVPNControl) serve(conn net.Conn) {
	defer close(o.done)
	defer conn.Close()
	o.mu.Lock()
	o.conn = conn
	closed := o.closed
	o.mu.Unlock()
	if closed {
		return
	}
	messages := bufio.NewReader(conn)
	for {
		line, err := messages.ReadString('\n')
		if err != nil {
			return // openvpn has ended.
		}
		commands, err := o.handle(strings.TrimRight(line, "\r\n"))
		if err != nil && o.ctx.Err() != nil && errors.Is(err, context.Cause(o.ctx)) {
			continue // The program has ended, so its remaining messages matter instead of the question.
		}
		if err != nil {
			o.mu.Lock()
			defer o.mu.Unlock()
			o.err = err
			return
		}
		for _, command := range commands {
			io.WriteString(conn, command+"\n") // If this fails, openvpn has ended. Its last messages can say why.
		}
	}
}

// handle returns the commands that are the answer to a message. An error means that the hop cannot work.
func (o *openVPNControl) handle(message string) (commands []string, err error) {
	message, isNotification := strings.CutPrefix(message, ">")
	kind, content, _ := strings.Cut(message, ":")
	if !isNotification {
		switch {
		case kind != "ERROR":
			return nil, nil
		case len(o.credentials) > 0:
			return nil, errors.New("openvpn does not accept a username or a password") // The message can contain a part of it.
		}
		return nil, fmt.Errorf("openvpn does not accept a command of pallium:%s", content)
	}
	switch kind {
	case "HOLD":
		// Before the first connection, openvpn has to know that it has to report its state. After a loss of the connection, it
		// must not hold again, because it would not pause between its attempts then.
		return []string{"state on", "hold off", "hold release"}, nil
	case "UPDOWN":
		o.update(content)
		return nil, nil
	case "STATE":
		return nil, o.changeState(strings.Split(content, ","))
	case "PASSWORD":
		return o.authenticate(content)
	case "NEED-OK", "NEED-STR", "NEED-CERTIFICATE", "PK_SIGN", "RSA_SIGN", "PROXY", "REMOTE":
		return nil, fmt.Errorf("openvpn requires an answer that pallium cannot give (%s). The reason is an option in the configuration "+
			"file", kind)
	}
	return nil, nil
}

// update handles a message about the network interface. The variables that describe it follow one after another.
func (o *openVPNControl) update(content string) {
	variable, isVariable := strings.CutPrefix(content, "ENV,")
	switch {
	case !isVariable:
		o.isUp = content == "UP"
		if o.isUp {
			o.variables = nil
		}
	case o.isUp && variable != "END":
		o.variables = append(o.variables, variable)
	}
}

// changeState handles a message about the connection to the server: the time, the new state, and details.
func (o *openVPNControl) changeState(fields []string) error {
	if len(fields) < 3 {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	switch state, detail := fields[1], fields[2]; state {
	case "CONNECTED":
		if len(o.variables) == 0 {
			return errors.New("openvpn has not created any network interface")
		}
		o.environment, o.lost, o.rejection = slices.Clone(o.variables), false, nil
		for _, credentials := range o.credentials {
			credentials.rejection, credentials.isDoubtful = nil, false
		}
		if detail != "SUCCESS" {
			o.log.Warn("openvpn could not set up everything, for example a route.", "result", detail)
		}
		select {
		case o.connections <- struct{}{}:
		default:
		}
	case "RECONNECTING":
		if o.environment != nil && !o.lost {
			o.log.Warn("The connection of openvpn is interrupted. openvpn tries to restore it.", "reason", detail)
		}
		o.lost = true
	}
	return nil
}

var (
	// openVPNRequest is a question for credentials. It can contain a further question of the server.
	openVPNRequest = regexp.MustCompile(`^Need '(.*?)' (username/password|password)(?: SC:(\d+),(.*))?$`)
	// openVPNRejection says that credentials are wrong, possibly with the reason of the server.
	openVPNRejection = regexp.MustCompile(`^Verification Failed: '(.*?)'(?: \['(.*)'\])?$`)
)

// authenticate handles a message about credentials.
func (o *openVPNControl) authenticate(content string) ([]string, error) {
	if match := openVPNRejection.FindStringSubmatch(content); match != nil {
		return nil, o.reject(match[1], match[2])
	}
	match := openVPNRequest.FindStringSubmatch(content)
	if match == nil {
		return nil, nil // Another message can contain a secret, namely a token that replaces the password.
	}
	kind, needsUsername, challenge := match[1], match[2] != "password", match[4]
	known := o.credentials[kind]
	if known == nil {
		known = o.fromProfile(kind)
		o.credentials[kind] = known
	}
	if err := o.complete(kind, needsUsername, known); err != nil {
		return nil, err
	}
	password := *known.password
	if challenge != "" {
		flags, err := strconv.Atoi(match[3])
		if err != nil {
			return nil, err
		}
		if password, err = o.solve(challenge, flags, password); err != nil {
			return nil, err
		}
	}
	var commands []string
	if needsUsername {
		command, err := openVPNAnswer("username", kind, *known.username)
		if err != nil {
			return nil, err
		}
		commands = append(commands, command)
	}
	command, err := openVPNAnswer("password", kind, password)
	if err != nil {
		return nil, err
	}
	return append(commands, command), nil
}

// openVPNAnswer returns the command that passes on a username or a password.
func openVPNAnswer(name, kind, value string) (string, error) {
	switch {
	case strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return "", fmt.Errorf("the %s contains a control character, which openvpn does not accept", name)
	case len(value) > maxOpenVPNArgument:
		return "", fmt.Errorf("the %s is too long for openvpn", name)
	}
	return name + " " + quoteForOpenVPN(kind) + " " + quoteForOpenVPN(value), nil
}

// fromProfile returns the part of the credentials that the profile contains.
func (o *openVPNControl) fromProfile(kind string) *openVPNCredentials {
	if kind != openVPNAuth {
		return new(openVPNCredentials)
	}
	return &openVPNCredentials{username: o.hop.Username, password: o.hop.Password}
}

// complete asks the user for the part of the credentials that is not known yet.
func (o *openVPNControl) complete(kind string, needsUsername bool, known *openVPNCredentials) error {
	asksUsername, asksPassword := needsUsername && known.username == nil, known.password == nil
	if !asksUsername && !asksPassword {
		return known.rejection // The same credentials would be wrong again.
	}
	subject := "for " + filepath.Base(o.hop.Config)
	if kind != openVPNAuth {
		subject = "for the " + kind + " in " + filepath.Base(o.hop.Config)
	}
	var err error
	if asksUsername {
		known.username, err = o.askUsername("OpenVPN username " + subject + ": ")
	}
	if err == nil && asksPassword {
		known.password, err = o.askUser("OpenVPN password "+subject+": ", false)
	}
	switch {
	case !errors.Is(err, errNoAnswer):
		known.rejection = nil
		return err
	case known.rejection != nil:
		return known.rejection // This is why pallium needs another answer.
	case kind == openVPNPrivateKey:
		return errors.New("the private key requires a passphrase, for which pallium can only ask you in a terminal")
	case kind != openVPNAuth:
		return fmt.Errorf("openvpn requires a password for the %s, for which pallium can only ask you in a terminal", kind)
	case asksUsername && asksPassword:
		return errors.New(`the server requires a username and a password. Set the properties "username" and "password" of the hop`)
	case asksUsername:
		return errors.New(`the server requires a username. Set the property "username" of the hop`)
	default:
		return errors.New(`the server requires a password. Set the property "password" of the hop`)
	}
}

// The meanings of the bits in the flags of a challenge.
const (
	challengeEcho   = 1 // The answer is not secret.
	challengeConcat = 2 // The answer follows the password without any separator.
)

// solve asks the user a question of the server, for example for a one-time password, and returns the password together with
// the answer.
func (o *openVPNControl) solve(challenge string, flags int, password string) (string, error) {
	answer, err := o.askUser(strings.TrimSpace(challenge)+" ", flags&challengeEcho != 0)
	switch {
	case errors.Is(err, errNoAnswer):
		return "", fmt.Errorf("the server has a question that you can only answer in a terminal at the start of the session: %s", challenge)
	case err != nil:
		return "", err
	case flags&challengeConcat != 0:
		return password + *answer, nil
	}
	encode := base64.StdEncoding.EncodeToString
	return "SCRV1:" + encode([]byte(password)) + ":" + encode([]byte(*answer)), nil
}

// askUsername repeats the question until the answer is not empty. Otherwise, openvpn would wait for another one forever.
func (o *openVPNControl) askUsername(text string) (*string, error) {
	for {
		name, err := o.askUser(text, true)
		if err != nil || *name != "" {
			return name, err
		}
	}
}

func (o *openVPNControl) askUser(text string, visible bool) (*string, error) {
	if o.ask == nil || o.ctx.Err() != nil {
		return nil, errNoAnswer
	}
	o.flush()
	o.asking.Store(true)
	defer o.asking.Store(false)
	answer, err := o.ask(o.ctx, supervisor.Question{Text: text, Visible: visible})
	if err != nil {
		return nil, err
	}
	return &answer, nil
}

// reject handles the message that credentials are wrong. After that, openvpn either ends, or tries it again, or asks for
// other credentials. This depends on its option auth-retry.
func (o *openVPNControl) reject(kind, reason string) error {
	if strings.HasPrefix(reason, "TEMP") {
		return nil // The server wants openvpn to try it again.
	}
	var err error
	// The parts are the flags, an ID, the username and the question.
	challenge := strings.SplitN(reason, ":", 5)
	hasQuestion := challenge[0] == "CRV1" && len(challenge) == 5
	switch {
	case hasQuestion:
		err = fmt.Errorf("the server has a question that pallium does not support: %s", challenge[4])
	case kind == openVPNAuth:
		err = errors.New("the server has rejected the username or the password")
	default:
		err = fmt.Errorf("the password for the %s is wrong", kind)
	}
	if reason != "" && !hasQuestion {
		err = fmt.Errorf("%w: %s", err, reason)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.rejection = err
	switch known := o.credentials[kind]; {
	case hasQuestion:
		return err
	case o.environment == nil || known == nil:
		o.credentials[kind] = o.fromProfile(kind) // The user can make a mistake.
		o.credentials[kind].rejection = err
	case known.isDoubtful:
		known.rejection = err // The server could lock the account after too many attempts.
	default:
		known.isDoubtful = true // It can also be that a token has expired that replaces them.
	}
	return nil
}

// quoteForOpenVPN returns a text as an argument of a command.
func quoteForOpenVPN(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}
