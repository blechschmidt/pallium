package tunnel

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/supervisor"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// replaceStderr redirects the standard error output to a file until the end of the test. The function returns its content.
func replaceStderr(t *testing.T) func() string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = file
	t.Cleanup(func() {
		os.Stderr = original
		file.Close()
	})
	return func() string {
		content, err := os.ReadFile(file.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
}

// connect returns a connection with the questions of a hop, and a channel that is closed when it has been served.
func (q *questions) connect(t *testing.T) (*ipc.Conn, <-chan struct{}) {
	t.Helper()
	client, server, err := ipc.Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	conn, err := ipc.FromFile(server)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		q.serve(t.Context(), conn)
		close(done)
	}()
	return client, done
}

func TestQuestions(t *testing.T) {
	const password, hostKey = "alice@ssh.test's password: ", "The authenticity of host 'ssh.test' can't be established.\n" +
		"Are you sure you want to continue connecting (yes/no/[fingerprint])? "
	for _, test := range []struct {
		name, text, kind string
		question         supervisor.Question
		answer           string
		err              error
		want, wantErr    string
	}{
		{"password", password, "", supervisor.Question{Text: password}, " pass\xff word ", nil, " pass\xff word ", ""},
		{"host key", hostKey, "", supervisor.Question{Text: hostKey, Visible: true}, "yes", nil, "yes", ""},
		{"host key again", "Please type 'yes', 'no' or the fingerprint: ", "", supervisor.Question{
			Text: "Please type 'yes', 'no' or the fingerprint: ", Visible: true,
		}, "no", nil, "no", ""},
		{"confirmed", "Use the key?", "confirm", supervisor.Question{Text: "Use the key? (yes/no) ", Visible: true}, " YES ", nil, " YES ", ""},
		{"not confirmed", "Use the key?", "confirm", supervisor.Question{Text: "Use the key? (yes/no) ", Visible: true}, "", nil, "",
			"the user has not confirmed this: Use the key?"},
		{"no answer", password, "", supervisor.Question{Text: password}, "", errors.New("no terminal"), "", "no terminal"},
	} {
		t.Run(test.name, func(t *testing.T) {
			stderr := replaceStderr(t)
			output, file, err := sysutil.NewOutput(nil)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			io.WriteString(file, "Permission denied, please try again.\n")
			q := &questions{output: output}
			q.ask = func(_ context.Context, question supervisor.Question) (string, error) {
				if question != test.question {
					t.Errorf("got the question %+v, want %+v", question, test.question)
				}
				if got := stderr(); got != "Permission denied, please try again.\n" {
					t.Errorf("the user has seen %q before the question", got)
				}
				if !q.isOpen() {
					t.Error("the question is not open")
				}
				return test.answer, test.err
			}
			conn, done := q.connect(t)
			got, err := askpassRequest{Text: test.text, Kind: test.kind}.send(conn)
			if message := errorText(err); message != test.wantErr || err == nil && got != test.want {
				t.Errorf("got %q (%q), want %q (%q)", got, message, test.want, test.wantErr)
			}
			<-done
			if q.isOpen() {
				t.Error("the question is still open")
			}
		})
	}
}

// TestQuietQuestions checks that the user of a quiet hop sees the question, but not the output of the program.
func TestQuietQuestions(t *testing.T) {
	stderr := replaceStderr(t)
	output, file, err := sysutil.NewOutput(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	io.WriteString(file, "a banner\n")
	q := &questions{output: output, quiet: true, ask: func(context.Context, supervisor.Question) (string, error) { return stderr(), nil }}
	conn, done := q.connect(t)
	if got, err := (askpassRequest{Text: "Password: "}).send(conn); err != nil || got != "" {
		t.Errorf("the user has seen %q before the question (%v)", got, err)
	}
	<-done
	if got := string(output.Release()); got != "a banner\n" { // It can still explain an error.
		t.Errorf("the output is %q", got)
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestQuestionsNotify checks that a message remains open until ssh ends the program that shows it.
func TestQuestionsNotify(t *testing.T) {
	stderr := replaceStderr(t)
	output, file, err := sysutil.NewOutput(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	q := &questions{output: output, ask: func(context.Context, supervisor.Question) (string, error) {
		t.Error("the user has got a question")
		return "", nil
	}}
	conn, done := q.connect(t)
	if err := conn.Send(askpassRequest{Text: "Touch the key", Kind: askpassNotify}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if !sysutil.WaitFor(ctx, time.Millisecond, func() bool { return stderr() == "Touch the key\n" }) {
		t.Errorf("the user has seen %q", stderr())
	}
	if !q.isOpen() {
		t.Error("the message is not open")
	}
	conn.Close()
	<-done
	if q.isOpen() {
		t.Error("the message is still open")
	}
}

func TestPrefersAskpass(t *testing.T) {
	for _, test := range []struct {
		program, require string
		want             bool
	}{
		{"", "", false}, {"ksshaskpass", "", false}, {"ksshaskpass", "never", false}, {"", "force", false},
		{"ksshaskpass", "force", true}, {"ksshaskpass", "Prefer", true},
	} {
		t.Setenv("SSH_ASKPASS", test.program)
		t.Setenv("SSH_ASKPASS_REQUIRE", test.require)
		if got := prefersAskpass(); got != test.want {
			t.Errorf("%s: got %t, want %t", strings.TrimSpace(test.program+" "+test.require), got, test.want)
		}
	}
}
