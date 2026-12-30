// Package supervisor contains both sides of the connection between the front end, which the user has started, and the
// supervisor, which owns a session. See doc/architecture.md.
package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/internal/security"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// stopTimeout is the time in which a supervisor has to clean up after a failed or cancelled start.
const stopTimeout = 30 * time.Second

// errEnded is the reason if a supervisor ends without telling why.
var errEnded = errors.New("the supervisor has ended unexpectedly")

// request is a message of the front end. It contains exactly one of its fields. The front end closes the connection to end
// the session.
type request struct {
	// Config is the configuration of the session. This is the first message.
	Config json.RawMessage `json:",omitempty"`
	// Answer belongs to the last question. There is one for every question.
	Answer *answer `json:",omitempty"`
}

// response is a message of the supervisor. It contains exactly one of its fields.
type response struct {
	// Ready contains information about the session, whose setup is complete.
	Ready json.RawMessage `json:",omitempty"`
	// Question is for the user. The next one follows only after the answer.
	Question *Question `json:",omitempty"`
	// Ended is the last message. It follows after the cleanup.
	Ended *ended `json:",omitempty"`
}

type ended struct {
	// Error is the reason why the session has failed, and CleanupError the reason why something of it is left.
	Error, CleanupError *ipc.Error
}

// Session is what the supervisor has to do for the session. It is used only in the supervisor.
type Session struct {
	// Cleanup runs after the function of the session has returned.
	sysutil.Cleanup
	// Input is the standard input for the programs of the setup, see [Dialog]. Ready closes it. It can be nil.
	Input   *os.File
	conn    *ipc.Conn
	answers chan answer

	asking    sync.Mutex // held while a question is open
	cannotAsk bool       // protected by asking
}

// Ready tells the front end that the setup is complete. The information is the result of Start.
func (s *Session) Ready(information any) error {
	content, err := json.Marshal(information)
	if err != nil {
		return err
	}
	s.asking.Lock()
	defer s.asking.Unlock()
	s.cannotAsk = true
	if s.Input != nil {
		s.Input.Close()
	}
	return s.conn.Send(response{Ready: content})
}

// Register defines a kind of session. Call it in an init function. The function runs in the supervisor and gets the
// configuration from Start. It has to
//
//   - set up the session and register how to remove it with session.Add,
//   - call session.Ready,
//   - wait until the context is cancelled, or until there is another reason to end the session,
//   - and return. An error is reported to the user.
//
// The context is cancelled if the front end ends or requests the end of the session, or if the supervisor gets a signal.
func Register[Config any](role string, run func(ctx context.Context, config Config, session *Session) error) {
	reexec.Register(role, func([]string) int {
		if err := supervise(run); err != nil {
			return 1
		}
		return 0
	})
}

// supervise returns an error if the session has failed. The error has already been reported.
func supervise[Config any](run func(context.Context, Config, *Session) error) error {
	conn, err := ipc.Inherited()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return err
	}
	// The signals must not end the process without the cleanup, and not interrupt it either.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	session := &Session{conn: conn, answers: make(chan answer, 1)}
	err = protect(func() error {
		var r request
		files, err := conn.Receive(&r, 1)
		if err != nil {
			return err
		}
		if len(files) > 0 {
			session.Input = files[0]
		}
		var config Config
		if err := json.Unmarshal(r.Config, &config); err != nil {
			return err
		}
		go func() {
			defer cancel()
			for {
				var r request
				if _, err := conn.Receive(&r, 0); err != nil {
					return // The front end has closed the connection or has ended.
				}
				if r.Answer != nil {
					session.answers <- *r.Answer
				}
			}
		}()
		return run(ctx, config, session)
	})
	cleanupErr := session.Cleanup.Run()
	if cleanupErr != nil {
		cleanupErr = fmt.Errorf("the session has not been removed completely: %w", cleanupErr)
	}
	sendErr := conn.Send(response{Ended: &ended{Error: ipc.NewError(err), CleanupError: ipc.NewError(cleanupErr)}})
	if sendErr != nil && cleanupErr != nil { // The front end has already ended, so it cannot tell the user.
		fmt.Fprintln(os.Stderr, "Error:", cleanupErr)
	}
	return errors.Join(err, cleanupErr)
}

// protect converts a panic to an error, so that the cleanup still runs.
func protect(f func() error) (err error) {
	defer func() {
		if reason := recover(); reason != nil {
			err = fmt.Errorf("panic: %v\n%s", reason, debug.Stack())
		}
	}()
	return f()
}

// Supervisor is a running supervisor from the point of view of the front end.
type Supervisor struct {
	cmd       *exec.Cmd
	conn      *ipc.Conn
	ask       Asker // nil if nobody can answer questions
	questions chan Question
	ready     chan json.RawMessage
	done      chan struct{}

	// The following fields are valid when done is closed.
	err        error // the reason for the end, including cleanupErr
	cleanupErr error
}

// Dialog is how the setup of a session can communicate with the user. The zero value means that it cannot.
type Dialog struct {
	// Ask answers the questions of the setup. It is not called any more after Start. If it is nil, all questions fail.
	Ask Asker
	// Input is the standard input for the programs of the setup. If it is nil, they do not get any.
	Input *os.File
}

// Start starts a supervisor and waits until its session is ready. The role is the first argument of Register. The
// configuration is converted to JSON for the supervisor, and the information of the session is stored in the last
// argument, which has to be a pointer.
//
// The supervisor sees itself as root, but without root privileges, it is only root in a user namespace of its own. The
// configuration must contain everything that depends on the user or their privileges.
//
// If the setup fails or the context is cancelled, Start waits until the supervisor has cleaned up. The error is that of
// the context only if nothing is left. After Start, the context has no effect. If the current process ends in any way, the
// session ends as well.
func Start(ctx context.Context, role string, config, information any, dialog Dialog) (*Supervisor, error) {
	attributes := &syscall.SysProcAttr{}
	if !security.IsRoot() {
		sysutil.MapUser(attributes, security.User{}, security.User{UID: os.Getuid(), GID: os.Getgid()})
	}
	s, err := start(role, config, attributes, dialog)
	if err != nil {
		return nil, fmt.Errorf("cannot start the supervisor of the session: %w", err)
	}
	if err := s.waitUntilReady(ctx, information); err != nil {
		return nil, err
	}
	return s, nil
}

func start(role string, config any, attributes *syscall.SysProcAttr, dialog Dialog) (*Supervisor, error) {
	content, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	conn, file, err := ipc.Pair()
	if err != nil {
		return nil, err
	}
	defer file.Close()
	cmd := reexec.Command(role)
	cmd.ExtraFiles = []*os.File{file}
	cmd.Stderr = os.Stderr
	attributes.Setsid = true // Ctrl+C must not end the supervisor or its helpers before the program has ended.
	cmd.SysProcAttr = attributes
	if err := cmd.Start(); err != nil {
		conn.Close()
		return nil, sysutil.ExplainStartError(cmd, err)
	}
	s := &Supervisor{
		cmd: cmd, conn: conn, ask: dialog.Ask,
		questions: make(chan Question, 1), ready: make(chan json.RawMessage, 1), done: make(chan struct{}),
	}
	var files []*os.File
	if dialog.Input != nil {
		files = append(files, dialog.Input)
	}
	sendErr := conn.Send(request{Config: content}, files...)
	go s.receive()
	if sendErr != nil {
		return nil, errors.Join(sendErr, s.Stop(stopTimeout))
	}
	return s, nil
}

// waitUntilReady waits for the end of the setup, and has questions answered in the meantime. After an error, the supervisor
// has ended.
func (s *Supervisor) waitUntilReady(ctx context.Context, information any) error {
	asking, stopAsking := context.WithCancel(ctx)
	var questions sync.WaitGroup
	defer questions.Wait() // The terminal must be in its original state.
	defer stopAsking()
	for {
		select {
		case question := <-s.questions:
			questions.Go(func() { s.answer(asking, question) })
		case content := <-s.ready:
			if err := json.Unmarshal(content, information); err != nil {
				return errors.Join(err, s.Stop(stopTimeout))
			}
			return nil
		case <-s.done:
			if s.err == nil {
				return errEnded
			}
			return s.err
		case <-ctx.Done():
			// The error of the setup is only a consequence of the context.
			if err := s.end(stopTimeout); err != nil {
				return err
			}
			if s.cleanupErr != nil {
				return s.cleanupErr
			}
			return context.Cause(ctx)
		}
	}
}

// receive waits for the messages and the end of the supervisor.
func (s *Supervisor) receive() {
	defer close(s.done)
	s.err = errEnded
	for {
		var r response
		if _, err := s.conn.Receive(&r, 0); err != nil {
			break
		}
		if r.Ended != nil {
			s.cleanupErr = r.Ended.CleanupError.Err()
			s.err = errors.Join(r.Ended.Error.Err(), s.cleanupErr)
			break
		}
		if r.Question != nil {
			s.questions <- *r.Question // This does not block, because the next one follows only after the answer.
			continue
		}
		select {
		case s.ready <- r.Ready:
		default: // Only the first one counts.
		}
	}
	s.conn.Close() // The supervisor ends at the latest when it notices this.
	if err := s.cmd.Wait(); err != nil && s.err == errEnded {
		s.err = fmt.Errorf("%w: %w", errEnded, err)
	}
}

// Done returns a channel that is closed when the supervisor has ended, together with everything that belongs to the
// session.
func (s *Supervisor) Done() <-chan struct{} { return s.done }

// Err returns the reason for the end of the session, or nil if it has ended without an error. Call it only after Done.
func (s *Supervisor) Err() error { return s.err }

// Stop ends the session and waits until the supervisor has cleaned up. It returns the error of the session, if there is
// one. After the timeout, the supervisor is killed.
func (s *Supervisor) Stop(timeout time.Duration) error {
	if err := s.end(timeout); err != nil {
		return err
	}
	return s.err
}

// end makes the supervisor end. An error means that it did not clean up in time.
func (s *Supervisor) end(timeout time.Duration) error {
	s.conn.CloseWrite() // fails if the supervisor has already ended
	select {
	case <-s.done:
		return nil
	case <-time.After(timeout):
	}
	if err := s.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	<-s.done
	return fmt.Errorf("the supervisor has not removed the session in time and has been killed: %w", s.err)
}
