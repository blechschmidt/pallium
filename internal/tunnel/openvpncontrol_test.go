package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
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
	c := Config{Index: 1}
	if user != nil {
		c.Ask = user.ask
	}
	o := c.newOpenVPNControl(t.Context(), &hops.OpenVPN{Config: "/etc/openvpn/client.ovpn", Username: username, Password: password})
	o.flush = func() {}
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
			environment: []string{"dev=tun1"},
		},
		{
			name: "the same interface after an interruption",
			dialog: slices.Concat(interfaceUp, []exchange{
				{connected, nil}, {">STATE:1,RECONNECTING,ping-restart,,,,,", nil}, {connected, nil},
			}),
			environment: []string{"dev=tun0"},
		},
		{
			name:        "failed route",
			dialog:      slices.Concat(interfaceUp, []exchange{{">STATE:1,CONNECTED,ROUTE_ERROR,10.40.1.2,198.51.100.40,1194,,", nil}}),
			environment: []string{"dev=tun0"},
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
			name: "long username", username: new(strings.Repeat("x", 800)), password: new("secret"),
			dialog: []exchange{{requestAuth, nil}}, failure: "the username is too long for openvpn",
		},
		{
			name: "questions", answers: []string{"jane", "secret"},
			dialog:    []exchange{{requestAuth, answerAuth("jane", "secret")}, {requestAuth, answerAuth("jane", "secret")}},
			questions: []supervisor.Question{username, password},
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
			if user != nil && !slices.Equal(user.questions, test.questions) {
				t.Errorf("got the questions %+v, want %+v", user.questions, test.questions)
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

func startFakeOpenVPN(t *testing.T, o *openVPNControl) *fakeOpenVPN {
	var other net.Conn
	f := &fakeOpenVPN{t: t}
	f.conn, other = net.Pipe()
	f.commands = bufio.NewReader(f.conn)
	o.listener = unusedListener{}
	go o.serve(other)
	return f
}

// unusedListener is a listener that has already been closed.
type unusedListener struct{ net.Listener }

func (unusedListener) Close() error { return net.ErrClosed }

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
	t.Run("end before the connection", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o := newTestControl(t, name, secret, nil)
			o.listener = unusedListener{}
			o.close()
			conn, other := net.Pipe()
			go o.serve(other) // This can happen at the same time as the end.
			if data, err := io.ReadAll(conn); err != nil || len(data) > 0 {
				t.Errorf("got %q and %v", data, err)
			}
		})
	})
}

func TestOpenVPNCommand(t *testing.T) {
	common := []string{
		"/usr/sbin/openvpn", "--script-security", "2", "--config", "a file.ovpn", "--management", "/a/socket", "unix",
		"--management-client", "--management-hold", "--management-up-down", "--management-query-passwords",
	}
	withCredentials := append(slices.Clone(common), "--auth-user-pass")
	for name, test := range map[string]struct {
		username, password *string
		want               []string
	}{
		"without credentials": {nil, nil, common},
		"username":            {new("jane"), nil, withCredentials},
		"password":            {nil, new(""), withCredentials},
	} {
		t.Run(name, func(t *testing.T) {
			hop := &hops.OpenVPN{Config: "a file.ovpn", Username: test.username, Password: test.password}
			if got := openVPNCommand("/usr/sbin/openvpn", hop, "/a/socket"); !slices.Equal(got, test.want) {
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
