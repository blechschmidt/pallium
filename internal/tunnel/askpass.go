package tunnel

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/supervisor"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// ssh starts another program if it needs to know something from the user, such as a password. In the namespaces of a hop,
// this is pallium itself. The new process passes the question on to the supervisor.
const (
	askpassName = "pallium-askpass"
	askpassPath = "/etc/" + askpassName
	// askpassSocket is the address of the supervisor. The at sign means that there is no file. The socket belongs to the
	// network namespace of the hop.
	askpassSocket = "@" + askpassName
	// askpassTimeout limits how long a program can take to send its question.
	askpassTimeout = 10 * time.Second
)

func init() { reexec.RegisterName(askpassName, askpass) }

// The following types are messages between the program that asks a question and the supervisor.
type (
	askpassRequest struct {
		Text string
		// Kind is the value of the variable SSH_ASKPASS_PROMPT.
		Kind string
	}
	askpassResponse struct {
		Answer ipc.Bytes
		Error  *ipc.Error
	}
)

// The values of the variable SSH_ASKPASS_PROMPT. By default, it does not exist.
const (
	askpassConfirm = "confirm" // The exit status is the answer to the question.
	askpassNotify  = "none"    // The text is only a message, for example that the user has to touch a security key.
)

// askpass is the main function of the program that ssh starts. Its argument is the question, and its output the answer.
func askpass(args []string) int {
	answer, err := askSupervisor(askpassRequest{Text: strings.Join(args, " "), Kind: os.Getenv("SSH_ASKPASS_PROMPT")})
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	fmt.Println(answer)
	return 0
}

func askSupervisor(request askpassRequest) (string, error) {
	socket, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: askpassSocket, Net: "unix"})
	if err != nil {
		return "", fmt.Errorf("the user cannot answer the question %q: %w", request.Text, err)
	}
	defer socket.Close()
	return request.send(ipc.NewConn(socket))
}

// send sends the question to the supervisor and returns the answer.
func (r askpassRequest) send(conn *ipc.Conn) (string, error) {
	if err := conn.Send(r); err != nil {
		return "", err
	}
	var response askpassResponse
	if _, err := conn.Receive(&response, 0); err != nil {
		return "", err
	}
	return string(response.Answer), response.Error.Err()
}

// questions answers the questions of the programs of a hop. The zero value does not answer any.
type questions struct {
	ask      supervisor.Asker
	output   *sysutil.Output
	quiet    bool // whether the user only sees the questions
	listener *net.UnixListener
	open     atomic.Int32 // the number of questions without an answer
}

// answerQuestions makes programs like ssh ask the user in the terminal, unless this is not possible or the user prefers
// another program for this purpose. It changes the environment of the account accordingly. Before a question, the user
// sees the output so far, which can contain the reason for the question.
func (c Config) answerQuestions(ctx context.Context, a *account, output *sysutil.Output) (*questions, error) {
	q := &questions{ask: c.Ask, output: output, quiet: c.Quiet}
	if c.Ask == nil || prefersAskpass() {
		return q, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(executable); err != nil {
		return nil, err
	} else if c.Root && a.user != nil && !mayUse(info, *a.user) {
		slog.Warn("If a program of the hop has a question, for example for a password, you cannot answer it, because the user of "+
			"the program is not permitted to execute pallium.", "hop", c.Index, "path", executable)
		return q, nil
	}
	if err := c.Set.Mount(ctx, []netns.Mount{{Source: executable, Target: askpassPath}}); err != nil {
		return nil, err
	}
	err = c.Set.Do(func() (err error) {
		q.listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: askpassSocket, Net: "unix"})
		return err
	})
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			socket, err := q.listener.AcceptUnix()
			if err != nil {
				return // The setup is over.
			}
			go q.serve(ctx, ipc.NewConn(socket))
		}
	}()
	a.env = sysutil.SetVariables(a.env, "SSH_ASKPASS="+askpassPath, "SSH_ASKPASS_REQUIRE=force")
	if os.Getenv("DISPLAY") == "" {
		a.env = sysutil.SetVariables(a.env, "DISPLAY=:") // Before version 8.4, ssh requires the variable, but does not use its value.
	}
	return q, nil
}

// prefersAskpass says whether the user has a program for passwords that ssh has to use even if there is a terminal.
func prefersAskpass() bool {
	require := strings.ToLower(os.Getenv("SSH_ASKPASS_REQUIRE"))
	return os.Getenv("SSH_ASKPASS") != "" && (require == "force" || require == "prefer")
}

// serve answers a single question.
func (q *questions) serve(ctx context.Context, conn *ipc.Conn) {
	defer conn.Close()
	q.open.Add(1)
	defer q.open.Add(-1)
	conn.SetReceiveDeadline(time.Now().Add(askpassTimeout))
	var request askpassRequest
	if _, err := conn.Receive(&request, 0); err != nil {
		slog.Debug("cannot receive the question of a program", "error", err)
		return
	}
	if !q.quiet {
		os.Stderr.Write(q.output.Release())
	}
	if request.Kind == askpassNotify {
		fmt.Fprintln(os.Stderr, request.Text)
		conn.SetReceiveDeadline(time.Time{})
		conn.Receive(new(askpassRequest), 0) // ssh ends the program when the user has done what the message says.
		return
	}
	answer, err := q.answer(ctx, request)
	conn.Send(askpassResponse{Answer: ipc.Bytes(answer), Error: ipc.NewError(err)}) // fails if the program has ended
}

func (q *questions) answer(ctx context.Context, request askpassRequest) (string, error) {
	question := supervisor.Question{Text: request.Text}
	switch request.Kind {
	case askpassConfirm:
		question.Text, question.Visible = request.Text+" (yes/no) ", true
	default:
		// ssh does not say which answers are secret. These are the questions about unknown servers.
		question.Visible = strings.Contains(request.Text, "(yes/no") || strings.Contains(request.Text, "'yes'")
	}
	answer, err := q.ask(ctx, question)
	if err == nil && request.Kind == askpassConfirm && !strings.EqualFold(strings.TrimSpace(answer), "yes") {
		err = fmt.Errorf("the user has not confirmed this: %s", request.Text)
	}
	return answer, err
}

// isOpen says whether the user has not answered a question yet.
func (q *questions) isOpen() bool { return q.open.Load() > 0 }

// end makes further questions impossible.
func (q *questions) end() {
	if q.listener != nil {
		q.listener.Close()
	}
}
