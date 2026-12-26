package supervisor

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAsk(t *testing.T) {
	questions := []Question{{Text: "Password: "}, {Text: "Continue? ", Visible: true}, {Text: "Refused?"}}
	answers := map[Question]string{questions[0]: "secret\xff\x00", questions[1]: "yes"}
	for name, test := range map[string]struct {
		ask  Asker
		want []string
	}{
		"answers": {
			ask: func(_ context.Context, question Question) (string, error) {
				if answer, ok := answers[question]; ok {
					return answer, nil
				}
				return "", errors.New("no answer")
			},
			want: []string{"secret\xff\x00", "yes", "error: no answer"},
		},
		"nobody": {want: slices.Repeat([]string{"error: nobody can answer questions"}, 3)},
	} {
		t.Run(name, func(t *testing.T) {
			var open, count atomic.Int32
			ask := test.ask
			if ask != nil {
				ask = func(ctx context.Context, question Question) (string, error) {
					if open.Add(1) > 1 {
						t.Error("the user gets several questions at the same time")
					}
					defer open.Add(-1)
					count.Add(1)
					time.Sleep(10 * time.Millisecond)
					return test.ask(ctx, question)
				}
			}
			s := startAsking(t, testConfig{Path: filepath.Join(t.TempDir(), "file"), Questions: questions}, ask)
			var information testInformation
			if err := s.waitUntilReady(t.Context(), &information); err != nil {
				t.Fatal(err)
			}
			// JSON does not support all characters, but the test does not need another encoding for the results.
			for i, want := range test.want {
				if got := information.Answers[i]; got != strings.ToValidUTF8(want, "\uFFFD") {
					t.Errorf("got the answer %q to the question %q, want %q", got, questions[i].Text, want)
				}
			}
			<-s.Done()
			if err := s.Err(); err == nil || err.Error() != "error: the user cannot answer questions any more" {
				t.Errorf("got the error %v for a question after the setup", err)
			}
			if got := count.Load(); test.ask != nil && got != int32(len(questions)) {
				t.Errorf("the user has got %d questions", got)
			}
		})
	}
}

// TestAskCancelled checks that nobody uses the terminal any more when the start has failed.
func TestAskCancelled(t *testing.T) {
	for name, end := range map[string]func(*Supervisor, context.CancelFunc){
		"start cancelled":   func(_ *Supervisor, cancel context.CancelFunc) { cancel() },
		"supervisor killed": func(s *Supervisor, _ context.CancelFunc) { s.cmd.Process.Kill() },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "file")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			asked := make(chan struct{})
			var asking atomic.Bool
			s := startAsking(t, testConfig{Path: path, Questions: []Question{{Text: "Password: "}}}, func(ctx context.Context, _ Question) (string, error) {
				asking.Store(true)
				defer asking.Store(false)
				close(asked)
				<-ctx.Done()
				time.Sleep(100 * time.Millisecond) // to restore the terminal
				return "", ctx.Err()
			})
			go func() {
				<-asked
				end(s, cancel)
			}()
			err := s.waitUntilReady(ctx, new(testInformation))
			if err == nil || asking.Load() {
				t.Errorf("got the error %v, and the user is still being asked: %t", err, asking.Load())
			}
			if name == "start cancelled" {
				if !errors.Is(err, context.Canceled) {
					t.Errorf("got the error %v", err)
				}
				checkRemoved(t, path)
			}
		})
	}
}

// TestAskAfterInterruption checks that a late answer is not taken for one to the next question.
func TestAskAfterInterruption(t *testing.T) {
	config := testConfig{Path: filepath.Join(t.TempDir(), "file"), Failure: "question"}
	s := startAsking(t, config, func(ctx context.Context, question Question) (string, error) {
		if question.Text != "First?" {
			t.Errorf("the user gets the question %q", question.Text)
		}
		select {
		case <-ctx.Done():
		case <-time.After(300 * time.Millisecond):
		}
		return "late answer", nil
	})
	err := s.waitUntilReady(t.Context(), new(testInformation))
	const want = "error: context deadline exceeded, error: the user cannot answer questions any more"
	if err == nil || err.Error() != want {
		t.Errorf("got the error %v, want %s", err, want)
	}
}
