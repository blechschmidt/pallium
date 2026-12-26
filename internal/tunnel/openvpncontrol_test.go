package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/supervisor"
)

// fakeUser answers questions one after another.
type fakeUser struct {
	questions []supervisor.Question
	answers   []string
	flushed   int // how often the user has got to see what openvpn has written so far
}

func (u *fakeUser) ask(ctx context.Context, question supervisor.Question) (string, error) {
	u.questions = append(u.questions, question)
	if len(u.questions) > len(u.answers) {
		return "", errors.New("the user is gone")
	}
	return u.answers[len(u.questions)-1], nil
}

// newTestControl returns the control connection of a hop. The user cannot answer questions if it is nil.
func newTestControl(t *testing.T, username, password *string, user *fakeUser) *openVPNControl {
	o := Config{}.newOpenVPNControl(t.Context(), &hops.OpenVPN{Config: "/etc/openvpn/client.ovpn", Username: username, Password: password})
	o.flush = func() {}
	if user != nil {
		o.ask, o.flush = user.ask, func() { user.flushed++ }
	}
	return o
}

// exchange is a message of openvpn, and what pallium has to answer.
type exchange struct {
	message string
	answer  []string
}

const (
	requestAuth = ">PASSWORD:Need 'Auth' username/password"
	rejectAuth  = ">PASSWORD:Verification Failed: 'Auth'"
	connected   = ">STATE:1735200000,CONNECTED,SUCCESS,10.40.1.2,198.51.100.40,1194,,,fd40:1::1000"
)

// interfaceUp are the messages about a new network interface.
var interfaceUp = []exchange{{">UPDOWN:UP", nil}, {">UPDOWN:ENV,dev=tun0", nil}, {">UPDOWN:ENV,END", nil}}

func answerAuth(username, password string) []string {
	return []string{`username "Auth" "` + username + `"`, `password "Auth" "` + password + `"`}
}

func TestOpenVPNControl(t *testing.T) {
	interrupted := func(reason string) string {
		return "level=WARN msg=\"The connection of openvpn is interrupted. openvpn tries to restore it.\" reason=" + reason + "\n"
	}
	const wrong = "the server has rejected the username or the password"
	question := func(text string, visible bool) supervisor.Question {
		return supervisor.Question{Text: text, Visible: visible}
	}
	username := question("OpenVPN username for client.ovpn: ", true)
	password := question("OpenVPN password for client.ovpn: ", false)
	for _, test := range []struct {
		name               string
		username, password *string
		answers            []string // of the user, who cannot answer any question if this is nil
		dialog             []exchange
		questions          []supervisor.Question
		environment        []string
		// failure is the result for the last message. problem is the reason if openvpn ends after it.
		failure, problem string
		warnings         string
	}{
		{
			name: "connection",
			dialog: []exchange{
				{">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info", nil},
				{">HOLD:Waiting for hold release:0", []string{"state on", "hold off", "hold release"}},
				{"SUCCESS: real-time state notification set to ON", nil},
				{"SUCCESS: hold flag set to OFF", nil},
				{"SUCCESS: hold release succeeded", nil},
				{">STATE:1735200000,WAIT,,,,,,", nil},
				{">STATE:1735200000,ASSIGN_IP,,10.40.1.2,,,,,fd40:1::1000", nil},
				{">UPDOWN:UP", nil},
				{">UPDOWN:ENV,dev=tun0", nil},
				{">UPDOWN:ENV,foreign_option_1=dhcp-option DNS 10.40.1.1", nil},
				{">UPDOWN:ENV,END", nil},
				{connected, nil},
			},
			environment: []string{"dev=tun0", "foreign_option_1=dhcp-option DNS 10.40.1.1"},
		},
		{
			name: "another interface after an interruption",
			dialog: slices.Concat(interfaceUp, []exchange{
				{connected, nil}, {">STATE:1,RECONNECTING,ping-restart,,,,,", nil},
				{">UPDOWN:DOWN", nil}, {">UPDOWN:ENV,dev=tun0", nil}, {">UPDOWN:ENV,END", nil},
				{">UPDOWN:UP", nil}, {">UPDOWN:ENV,dev=tun1", nil}, {">UPDOWN:ENV,END", nil}, {connected, nil},
			}),
			environment: []string{"dev=tun1"}, warnings: interrupted("ping-restart"),
		},
		{
			name: "the same interface after an interruption",
			dialog: slices.Concat(interfaceUp, []exchange{
				{connected, nil}, {">STATE:1,RECONNECTING,ping-restart,,,,,", nil}, {connected, nil},
			}),
			environment: []string{"dev=tun0"}, warnings: interrupted("ping-restart"),
		},
		{
			// openvpn describes an interface in the same way before it removes the interface.
			name: "an interface that disappears",
			dialog: slices.Concat(interfaceUp, []exchange{
				{connected, nil}, {">UPDOWN:DOWN", nil}, {">UPDOWN:ENV,dev=tun0", nil}, {">UPDOWN:ENV,signal=sigusr1", nil},
				{">UPDOWN:ENV,END", nil}, {connected, nil},
			}),
			environment: []string{"dev=tun0"},
		},
		{
			// Attempts before the first connection do not interrupt anything, and there is only one message for each interruption.
			name: "several attempts",
			dialog: slices.Concat([]exchange{{">STATE:1,RECONNECTING,early,,,,,", nil}}, interfaceUp, []exchange{
				{connected, nil}, {">STATE:1,RECONNECTING,first,,,,,", nil}, {">STATE:1,RECONNECTING,second,,,,,", nil},
				{connected, nil}, {">STATE:1,RECONNECTING,third,,,,,", nil},
			}),
			environment: []string{"dev=tun0"}, warnings: interrupted("first") + interrupted("third"),
		},
		{
			name:        "failed route",
			dialog:      slices.Concat(interfaceUp, []exchange{{">STATE:1,CONNECTED,ROUTE_ERROR,10.40.1.2,198.51.100.40,1194,,", nil}}),
			environment: []string{"dev=tun0"},
			warnings:    "level=WARN msg=\"openvpn could not set up everything, for example a route.\" result=ROUTE_ERROR\n",
		},
		{
			name:    "no interface",
			dialog:  []exchange{{connected, nil}},
			failure: "openvpn has not created any network interface",
		},
		{
			name: "credentials of the profile", username: new("jane"), password: new("secret"), answers: []string{"unused"},
			dialog: []exchange{{requestAuth, answerAuth("jane", "secret")}},
		},
		{
			name: "special characters", username: new(`dom\jane`), password: new(`" ' \" $x ü%`),
			dialog: []exchange{{requestAuth, answerAuth(`dom\\jane`, `\" ' \\\" $x ü%`)}},
		},
		{
			name: "empty password", username: new("jane"), password: new(""),
			dialog: []exchange{{requestAuth, answerAuth("jane", "")}},
		},
		{
			name: "control character", username: new("jane"), password: new("secret\nexit"),
			dialog: []exchange{{requestAuth, nil}}, failure: "the password contains a control character, which openvpn does not accept",
		},
		{
			name: "delete character", username: new("jane\x7f"), password: new("secret"),
			dialog: []exchange{{requestAuth, nil}}, failure: "the username contains a control character, which openvpn does not accept",
		},
		{
			name: "longest arguments", username: new(strings.Repeat("ü", 128)), password: new(strings.Repeat(`"`, 256)),
			dialog: []exchange{{requestAuth, answerAuth(strings.Repeat("ü", 128), strings.Repeat(`\"`, 256))}},
		},
		{
			name: "long username", username: new(strings.Repeat("ü", 129)), password: new("secret"),
			dialog: []exchange{{requestAuth, nil}}, failure: "the username is too long for openvpn",
		},
		{
			name: "long password", username: new("jane"), password: new(strings.Repeat("x", 257)),
			dialog: []exchange{{requestAuth, nil}}, failure: "the password is too long for openvpn",
		},
		{
			name: "questions", answers: []string{"jane", "secret"},
			dialog:    []exchange{{requestAuth, answerAuth("jane", "secret")}, {requestAuth, answerAuth("jane", "secret")}},
			questions: []supervisor.Question{username, password},
		},
		{
			name: "empty username", answers: []string{"", "", "jane", "secret"},
			dialog: []exchange{{requestAuth, answerAuth("jane", "secret")}}, questions: []supervisor.Question{username, username, username, password},
		},
		{
			name: "question for the password", username: new("jane"), answers: []string{"secret"},
			dialog: []exchange{{requestAuth, answerAuth("jane", "secret")}}, questions: []supervisor.Question{password},
		},
		{
			name: "question for the username", password: new("secret"), answers: []string{"jane"},
			dialog: []exchange{{requestAuth, answerAuth("jane", "secret")}}, questions: []supervisor.Question{username},
		},
		{
			name: "no answer", answers: []string{},
			dialog: []exchange{{requestAuth, nil}}, questions: []supervisor.Question{username}, failure: "the user is gone",
		},
		{
			name: "no credentials", dialog: []exchange{{requestAuth, nil}},
			failure: `the server requires a username and a password. Set the properties "username" and "password" of the hop`,
		},
		{
			name: "no username", password: new("secret"), dialog: []exchange{{requestAuth, nil}},
			failure: `the server requires a username. Set the property "username" of the hop`,
		},
		{
			name: "no password", username: new("jane"), dialog: []exchange{{requestAuth, nil}},
			failure: `the server requires a password. Set the property "password" of the hop`,
		},
		{
			// Before that, the user has given the credentials for the server.
			name: "private key", username: new("jane"), password: new("secret"), answers: []string{"passphrase"},
			dialog: []exchange{
				{">PASSWORD:Need 'Private Key' password", []string{`password "Private Key" "passphrase"`}},
				{requestAuth, answerAuth("jane", "secret")},
			},
			questions: []supervisor.Question{question("OpenVPN password for the Private Key in client.ovpn: ", false)},
		},
		{
			name: "private key without a terminal", password: new("secret"),
			dialog:  []exchange{{">PASSWORD:Need 'Private Key' password", nil}},
			failure: "the private key requires a passphrase, for which pallium can only ask you in a terminal",
		},
		{
			name: "proxy without a terminal", username: new("jane"), password: new("secret"),
			dialog:  []exchange{{">PASSWORD:Need 'HTTP Proxy' username/password", nil}},
			failure: "openvpn requires a password for the HTTP Proxy, for which pallium can only ask you in a terminal",
		},
		{
			name: "one-time password", username: new("jane"), password: new("secret"), answers: []string{"123", "456"},
			dialog: []exchange{
				{requestAuth + " SC:1,Enter the PIN, please", answerAuth("jane", "SCRV1:c2VjcmV0:MTIz")},
				{requestAuth + " SC:0,Enter the PIN, please", answerAuth("jane", "SCRV1:c2VjcmV0:NDU2")},
			},
			questions: []supervisor.Question{question("Enter the PIN, please ", true), question("Enter the PIN, please ", false)},
		},
		{
			name: "one-time password after the usual one", username: new("jane"), password: new("secret"), answers: []string{"123"},
			dialog:    []exchange{{requestAuth + " SC:3,PIN: ", answerAuth("jane", "secret123")}},
			questions: []supervisor.Question{question("PIN: ", true)},
		},
		{
			// Both parts are longer after encoding.
			name: "one-time password after a long one", username: new("jane"), password: new(strings.Repeat("x", 180)), answers: []string{"1234567"},
			dialog:    []exchange{{requestAuth + " SC:0,PIN:", nil}},
			questions: []supervisor.Question{question("PIN: ", false)}, failure: "the password is too long for openvpn",
		},
		{
			name: "one-time password without a terminal", username: new("jane"), password: new("secret"),
			dialog:  []exchange{{requestAuth + " SC:1,Enter the PIN", nil}},
			failure: "the server has a question that you can only answer in a terminal at the start of the session: Enter the PIN",
		},
		{
			name: "wrong credentials", username: new("jane"), password: new("wrong"), answers: []string{"unused"},
			dialog: []exchange{{requestAuth, answerAuth("jane", "wrong")}, {rejectAuth, nil}}, problem: wrong,
		},
		{
			name: "wrong credentials with a reason", username: new("jane"), password: new("wrong"),
			dialog:  []exchange{{requestAuth, answerAuth("jane", "wrong")}, {rejectAuth + " ['Your account is locked.']", nil}},
			problem: wrong + ": Your account is locked.",
		},
		{
			name: "wrong credentials, and no better ones", username: new("jane"), password: new("wrong"), answers: []string{"unused"},
			dialog:  []exchange{{requestAuth, answerAuth("jane", "wrong")}, {rejectAuth, nil}, {requestAuth, nil}},
			failure: wrong,
		},
		{
			name: "wrong answer", username: new("jane"), answers: []string{"wrong", "secret"},
			dialog: []exchange{
				{requestAuth, answerAuth("jane", "wrong")}, {rejectAuth, nil}, {requestAuth, answerAuth("jane", "secret")},
				{requestAuth, answerAuth("jane", "secret")},
			},
			questions: []supervisor.Question{password, password}, problem: wrong,
		},
		{
			name: "wrong answer before the connection", username: new("jane"), answers: []string{"wrong", "secret"},
			dialog: slices.Concat(
				[]exchange{{requestAuth, answerAuth("jane", "wrong")}, {rejectAuth, nil}, {requestAuth, answerAuth("jane", "secret")}},
				interfaceUp, []exchange{{connected, nil}},
			),
			questions: []supervisor.Question{password, password}, environment: []string{"dev=tun0"},
		},
		{
			name: "wrong passphrase", username: new("jane"), password: new("secret"), answers: []string{"wrong"},
			dialog: []exchange{
				{">PASSWORD:Need 'Private Key' password", []string{`password "Private Key" "wrong"`}},
				{">PASSWORD:Verification Failed: 'Private Key'", nil},
				{requestAuth, answerAuth("jane", "secret")},
			},
			questions: []supervisor.Question{question("OpenVPN password for the Private Key in client.ovpn: ", false)},
			problem:   "the password for the Private Key is wrong",
		},
		{
			name: "temporary failure", username: new("jane"), password: new("secret"),
			dialog: []exchange{
				{requestAuth, answerAuth("jane", "secret")}, {rejectAuth + " ['TEMP[backoff 1]:The server is busy']", nil},
				{requestAuth, answerAuth("jane", "secret")},
			},
		},
		{
			name: "question of the server", username: new("jane"), password: new("secret"), answers: []string{"unused"},
			dialog: []exchange{
				{requestAuth, answerAuth("jane", "secret")},
				{rejectAuth + " ['CRV1:R,E:Om01u7Fh4LrGBS7:amFuZQ==:Enter the PIN: now']", nil},
			},
			failure: "the server has a question that pallium does not support: Enter the PIN: now",
		},
		{
			// After an interruption, openvpn can ask again. The server can also have forgotten what it has used instead of the
			// password. pallium still knows it, and must not disturb the programs of the user.
			name: "answers after the connection", answers: []string{"jane", "secret"},
			dialog: slices.Concat(
				[]exchange{{requestAuth, answerAuth("jane", "secret")}}, interfaceUp,
				[]exchange{{connected, nil}, {rejectAuth, nil}, {requestAuth, answerAuth("jane", "secret")}},
			),
			questions: []supervisor.Question{username, password}, environment: []string{"dev=tun0"}, problem: wrong,
		},
		{
			// If the server insists, it could lock the account after many attempts. A connection proves that the credentials are right.
			name: "wrong credentials after the connection", username: new("jane"), password: new("secret"), answers: []string{"unused"},
			dialog: slices.Concat(
				[]exchange{{requestAuth, answerAuth("jane", "secret")}}, interfaceUp,
				[]exchange{
					{connected, nil}, {rejectAuth, nil}, {requestAuth, answerAuth("jane", "secret")},
					{connected, nil}, {rejectAuth, nil}, {requestAuth, answerAuth("jane", "secret")}, {rejectAuth, nil}, {requestAuth, nil},
				},
			),
			environment: []string{"dev=tun0"}, failure: wrong,
		},
		{
			name: "question of the server after the connection", username: new("jane"), password: new("secret"),
			dialog: slices.Concat(
				[]exchange{{requestAuth, answerAuth("jane", "secret")}}, interfaceUp,
				[]exchange{{connected, nil}, {rejectAuth + " ['CRV1:R:ID:amFuZQ==:Enter the PIN']", nil}},
			),
			environment: []string{"dev=tun0"}, failure: "the server has a question that pallium does not support: Enter the PIN",
		},
		{
			// openvpn has read the credentials for the server from a file, so pallium does not know them.
			name:        "other credentials after the connection",
			dialog:      slices.Concat(interfaceUp, []exchange{{connected, nil}, {rejectAuth, nil}, {requestAuth, nil}}),
			environment: []string{"dev=tun0"}, failure: wrong,
		},
		{
			// With "auth-retry nointeract", openvpn tries the same credentials again without asking. The server accepts them now.
			name: "credentials of the profile after a mistake of the server", username: new("jane"), password: new("secret"),
			dialog: slices.Concat(
				[]exchange{{requestAuth, answerAuth("jane", "secret")}, {rejectAuth, nil}}, interfaceUp,
				[]exchange{{connected, nil}, {requestAuth, answerAuth("jane", "secret")}},
			),
			environment: []string{"dev=tun0"},
		},
		{name: "token", dialog: []exchange{{">PASSWORD:Auth-Token:SESS_ID_AT_secret", nil}}},
		{
			name: "smart card", dialog: []exchange{{">NEED-OK:Need 'token-insertion-request' confirmation MSG:Please insert it", nil}},
			failure: "openvpn requires an answer that pallium cannot give (NEED-OK). The reason is an option in the configuration file",
		},
		{
			name: "rejected command", dialog: []exchange{{"ERROR: unknown command, enter 'help' for more options", nil}},
			failure: "openvpn does not accept a command of pallium: unknown command, enter 'help' for more options",
		},
		{
			name: "rejected password", username: new("jane"), password: new("secret"),
			dialog: []exchange{
				{requestAuth, answerAuth("jane", "secret")}, {"SUCCESS: 'Auth' username entered, but not yet verified", nil},
				{"ERROR: Options error: Parameter at TCP:0 is too long (3 chars max): sec", nil},
			},
			failure: "openvpn does not accept a username or a password",
		},
		{
			name: "other messages",
			dialog: []exchange{
				{"", nil}, {">", nil}, {">FATAL:Cannot allocate TUN/TAP dev dynamically", nil}, {">LOG:1735200000,W,NOTE", nil},
				{">STATE:1735200000", nil}, {">PASSWORD:", nil}, {">BYTECOUNT:1,2", nil}, {"END", nil},
				{">HOLD", []string{"state on", "hold off", "hold release"}},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var user *fakeUser
			if test.answers != nil {
				user = &fakeUser{answers: test.answers}
			}
			o := newTestControl(t, test.username, test.password, user)
			var warnings strings.Builder
			o.log = slog.New(slog.NewTextHandler(&warnings, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
				if a.Key == slog.TimeKey {
					return slog.Attr{}
				}
				return a
			}}))
			for i, e := range test.dialog {
				failure := ""
				if i == len(test.dialog)-1 {
					failure = test.failure
				}
				answer, err := o.handle(e.message)
				if message := messageOf(err); message != failure || !slices.Equal(answer, e.answer) {
					t.Fatalf("got the answer %q and the error %q for %q, want %q and %q", answer, message, e.message, e.answer, failure)
				}
			}
			if user != nil && (!slices.Equal(user.questions, test.questions) || user.flushed != len(test.questions)) {
				t.Errorf("got the questions %+v after %d updates of the output, want %+v", user.questions, user.flushed, test.questions)
			}
			if warnings.String() != test.warnings {
				t.Errorf("got the warnings %q, want %q", &warnings, test.warnings)
			}
			if environment, _ := o.tunnel(); !slices.Equal(environment, test.environment) {
				t.Errorf("got the environment %q, want %q", environment, test.environment)
			}
			if got := messageOf(o.problem()); got != test.problem && test.failure == "" {
				t.Errorf("got the problem %q, want %q", got, test.problem)
			}
		})
	}
}

func messageOf(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// fakeOpenVPN is the other end of a control connection.
type fakeOpenVPN struct {
	t        *testing.T
	conn     net.Conn
	commands *bufio.Reader
}

// startFakeOpenVPN connects to pallium. It works only in a bubble of the package synctest.
func startFakeOpenVPN(t *testing.T, o *openVPNControl) *fakeOpenVPN {
	conn, other := net.Pipe()
	o.listener = newFakeListener(other)
	go o.accept()
	synctest.Wait()
	return &fakeOpenVPN{t: t, conn: conn, commands: bufio.NewReader(conn)}
}

// fakeListener is a listener for the given connections.
type fakeListener struct {
	net.Listener
	conns  chan net.Conn
	closed context.Context
	close  context.CancelFunc
}

func newFakeListener(conns ...net.Conn) fakeListener {
	l := fakeListener{conns: make(chan net.Conn, len(conns))}
	l.closed, l.close = context.WithCancel(context.Background())
	for _, conn := range conns {
		l.conns <- conn
	}
	return l
}

func (l fakeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed.Done():
		return nil, net.ErrClosed
	}
}

func (l fakeListener) Close() error {
	l.close()
	return nil
}

func (f *fakeOpenVPN) send(messages ...string) {
	f.t.Helper()
	for _, message := range messages {
		if _, err := io.WriteString(f.conn, message+"\r\n"); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fakeOpenVPN) expect(commands ...string) {
	f.t.Helper()
	for _, want := range commands {
		if got, err := f.commands.ReadString('\n'); err != nil || got != want+"\n" {
			f.t.Fatalf("got the command %q and the error %v, want %q", got, err, want)
		}
	}
}

// expectEnd waits until pallium has closed the connection.
func (f *fakeOpenVPN) expectEnd() {
	f.t.Helper()
	if data, err := io.ReadAll(f.commands); err != nil || len(data) > 0 {
		f.t.Fatalf("got the commands %q and the error %v", data, err)
	}
}

func TestOpenVPNConnection(t *testing.T) {
	name, secret := new("jane"), new("secret")
	t.Run("success", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := newTestControl(t, name, secret, nil)
			f := startFakeOpenVPN(t, o)
			f.send(">HOLD:Waiting for hold release:0")
			f.expect("state on", "hold off", "hold release")
			f.send("SUCCESS: hold release succeeded", requestAuth)
			f.expect(answerAuth("jane", "secret")...)
			if environment, err := o.tunnel(); environment != nil || err != nil {
				t.Errorf("got %q and %v before the connection", environment, err)
			}
			if o.listener.(fakeListener).closed.Err() == nil {
				t.Error("another program could connect")
			}
			for _, message := range interfaceUp {
				f.send(message.message)
			}
			f.send(connected)
			synctest.Wait()
			if environment, err := o.tunnel(); !slices.Equal(environment, []string{"dev=tun0"}) || err != nil {
				t.Errorf("got %q and %v", environment, err)
			}
			if err := o.close(); err != nil {
				t.Error(err)
			}
			f.expectEnd()
			if err := o.lastProblem(); err != nil {
				t.Error(err)
			}
		})
	})
	t.Run("impossible", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := newTestControl(t, nil, nil, nil)
			f := startFakeOpenVPN(t, o)
			f.send(requestAuth)
			f.expectEnd() // so openvpn ends
			for _, err := range []error{o.lastProblem(), o.problem()} {
				if err == nil || !strings.HasPrefix(err.Error(), "the server requires a username and a password.") {
					t.Errorf("got %v", err)
				}
			}
			if _, err := o.tunnel(); err == nil {
				t.Error("there is no error while pallium waits for the connection")
			}
		})
	})
	// The program can end while the user is still thinking about an answer. What it has written since then says why.
	t.Run("end during a question", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := newTestControl(t, name, nil, nil)
			o.ask = func(ctx context.Context, _ supervisor.Question) (string, error) {
				<-ctx.Done()
				return "", context.Cause(ctx)
			}
			f := startFakeOpenVPN(t, o)
			f.send(requestAuth)
			synctest.Wait()
			if !o.asking.Load() {
				t.Error("the time for the question counts")
			}
			go func() {
				f.send(rejectAuth + " ['Too slow']")
				f.conn.Close()
			}()
			start := time.Now()
			if got := messageOf(o.lastProblem()); got != "the server has rejected the username or the password: Too slow" {
				t.Errorf("got %q", got)
			}
			if waited := time.Since(start); waited > 0 {
				t.Errorf("the program has ended, but the result has taken %v", waited)
			}
			if o.asking.Load() {
				t.Error("the time after the question does not count")
			}
		})
	})
	t.Run("end of the setup during a question", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			user := &fakeUser{answers: []string{"secret"}}
			o := newTestControl(t, name, nil, user)
			f := startFakeOpenVPN(t, o)
			o.stopAsk()
			f.send(requestAuth)
			f.expectEnd()
			if len(user.questions) > 0 {
				t.Errorf("got the questions %+v", user.questions)
			}
			if err := o.lastProblem(); err == nil {
				t.Error("there is no error")
			}
		})
	})
	// openvpn has already ended when pallium answers.
	t.Run("last messages", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := newTestControl(t, name, secret, nil)
			f := startFakeOpenVPN(t, o)
			f.send(requestAuth + "\r\n" + rejectAuth + " ['Try it later']")
			f.conn.Close()
			if got := messageOf(o.lastProblem()); got != "the server has rejected the username or the password: Try it later" {
				t.Errorf("got %q", got)
			}
		})
	})
	// The connection of a program can outlive it if it has started others.
	t.Run("connection after the end", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := newTestControl(t, name, secret, nil)
			f := startFakeOpenVPN(t, o)
			start := time.Now()
			if err := o.lastProblem(); err != nil {
				t.Error(err)
			}
			if waited := time.Since(start); waited != openVPNCloseTimeout {
				t.Errorf("got the result after %v", waited)
			}
			f.conn.Close()
		})
	})
	t.Run("no connection", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := newTestControl(t, name, secret, nil)
			o.listener = newFakeListener()
			go o.accept()
			start := time.Now()
			if err := o.lastProblem(); err != nil {
				t.Error(err)
			}
			if waited := time.Since(start); waited > 0 {
				t.Errorf("openvpn has not connected before its end, but the result has taken %v", waited)
			}
		})
	})
	t.Run("connection during the end", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := newTestControl(t, name, secret, nil)
			o.listener = newFakeListener()
			o.close()
			conn, other := net.Pipe()
			go o.serve(other)
			if data, err := io.ReadAll(conn); err != nil || len(data) > 0 {
				t.Errorf("got %q and %v", data, err)
			}
		})
	})
}

func TestQuietOpenVPNControl(t *testing.T) {
	for _, quiet := range []bool{false, true} {
		o := Config{Quiet: quiet}.newOpenVPNControl(t.Context(), &hops.OpenVPN{})
		if o.log.Enabled(t.Context(), slog.LevelWarn) == quiet {
			t.Errorf("the user gets to know about interruptions: %v", !quiet)
		}
	}
}

func TestAwaitOpenVPNConnection(t *testing.T) {
	o := Config{}.newOpenVPNControl(t.Context(), &hops.OpenVPN{})
	for range 2 { // openvpn does not wait until somebody is interested in its connections.
		for _, message := range []string{">UPDOWN:UP", ">UPDOWN:ENV,dev=tun0", ">UPDOWN:ENV,END", ">STATE:1,CONNECTED,SUCCESS,10.8.0.2"} {
			if _, err := o.handle(message); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !o.awaitConnection() {
		t.Error("nobody gets to know about the connection")
	}
	close(o.done)
	if o.awaitConnection() {
		t.Error("there is another connection after the end of openvpn")
	}
}

func TestOpenVPNCommand(t *testing.T) {
	common := []string{
		"/usr/sbin/openvpn", "--script-security", "2", "--config", "a file.ovpn", "--mark", "7367788", "--management", "/a/socket", "unix",
		"--management-client", "--management-hold", "--management-up-down", "--management-query-passwords",
	}
	withCredentials := append(slices.Clone(common), "--auth-user-pass")
	for name, test := range map[string]struct {
		username, password *string
		permitsScript      bool
		want               []string
	}{
		"without credentials": {nil, nil, false, common},
		"username":            {new("jane"), nil, false, withCredentials},
		"password":            {nil, new(""), false, withCredentials},
		"script":              {nil, nil, true, append(slices.Clone(common), "--up", "/bin/sh -c :")},
	} {
		t.Run(name, func(t *testing.T) {
			hop := &hops.OpenVPN{Config: "a file.ovpn", Username: test.username, Password: test.password}
			if got := openVPNCommand("/usr/sbin/openvpn", hop, "/a/socket", test.permitsScript); !slices.Equal(got, test.want) {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestStopwatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newStopwatch()
		var want time.Duration
		for i, isAnswering := range []bool{false, false, true, true, false} {
			time.Sleep(time.Second)
			if !isAnswering {
				want += time.Second
			}
			if got := s.read(isAnswering); got != want {
				t.Errorf("got %v after %d seconds, want %v", got, i+1, want)
			}
		}
	})
}
