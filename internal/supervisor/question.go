package supervisor

import (
	"context"
	"errors"

	"github.com/blechschmidt/pallium/internal/ipc"
)

// Question is something that only the user knows, for example the password for a server.
type Question struct {
	// Text is what the user sees in front of the answer. It can come from a server.
	Text string
	// Visible says that the answer is not secret, so that the user can see what they type.
	Visible bool
}

// Asker asks the user a question and returns the answer. The context ends as soon as nobody needs the answer any more.
type Asker func(ctx context.Context, question Question) (string, error)

// answer is the answer of the front end to a question.
type answer struct {
	Text  ipc.Bytes // A password can have any encoding.
	Error *ipc.Error
}

// Ask asks the user a question and waits for the answer. This is only possible during the setup, because the terminal
// belongs to the program of the user later. If several goroutines have questions, the user gets one after another. An
// error of the context makes further questions impossible.
func (s *Session) Ask(ctx context.Context, question Question) (string, error) {
	s.asking.Lock()
	defer s.asking.Unlock()
	if s.cannotAsk {
		return "", errors.New("the user cannot answer questions any more")
	}
	if err := s.conn.Send(response{Question: &question}); err != nil {
		return "", err
	}
	select {
	case a := <-s.answers:
		return string(a.Text), a.Error.Err()
	case <-ctx.Done():
		s.cannotAsk = true // The next answer would be the one to this question.
		return "", context.Cause(ctx)
	}
}

// answer asks the user a question of the supervisor.
func (s *Supervisor) answer(ctx context.Context, question Question) {
	text, err := "", errors.New("nobody can answer questions")
	if s.ask != nil {
		text, err = s.ask(ctx, question)
	}
	s.conn.Send(request{Answer: &answer{Text: ipc.Bytes(text), Error: ipc.NewError(err)}}) // fails if the supervisor has ended
}
