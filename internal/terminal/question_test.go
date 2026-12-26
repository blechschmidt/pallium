package terminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAsk(t *testing.T) {
	type result struct {
		answer string
		err    error
	}
	const question = "Password: "
	for name, test := range map[string]struct {
		question string
		visible  bool
		// answer plays the user, who sees the question at the other end of the terminal.
		answer func(t *testing.T, user *os.File, cancel context.CancelFunc)
		want   string
		err    error
	}{
		"hidden": {
			answer: func(t *testing.T, user *os.File, _ context.CancelFunc) {
				write(t, user, " secret with spaces \r")
				read(t, user, "\r\n")
			},
			want: " secret with spaces ",
		},
		"visible": {
			visible: true,
			answer: func(t *testing.T, user *os.File, _ context.CancelFunc) {
				write(t, user, "ja\x7f\x7fyes\r") // The terminal supports the backspace key.
				read(t, user, "ja\b \b\b \byes\r\n")
			},
			want: "yes",
		},
		"empty": {
			answer: func(t *testing.T, user *os.File, _ context.CancelFunc) { write(t, user, "\r") },
		},
		"cancelled": {
			answer: func(t *testing.T, user *os.File, cancel context.CancelFunc) {
				write(t, user, "incomplete")
				cancel()
				read(t, user, "\r\n")
			},
			err: context.Canceled,
		},
		"no answer": {
			answer: func(t *testing.T, user *os.File, _ context.CancelFunc) {
				write(t, user, "\x04")
				read(t, user, "\r\n")
			},
			err: io.EOF,
		},
		"continued": {
			answer: func(t *testing.T, user *os.File, _ context.CancelFunc) {
				write(t, user, "incomplete")
				if err := unix.Kill(os.Getpid(), syscall.SIGCONT); err != nil {
					t.Fatal(err)
				}
				read(t, user, question)
				write(t, user, "answer\r")
			},
			want: "answer",
		},
		"control characters": {
			question: "\x1b[2Jline\nü\x07\u009b: ",
			answer: func(t *testing.T, user *os.File, _ context.CancelFunc) {
				read(t, user, "\uFFFD[2Jline\r\nü\uFFFD\uFFFD: ")
				write(t, user, "answer\r")
			},
			want: "answer",
		},
	} {
		t.Run(name, func(t *testing.T) {
			user, terminal := open(t, Size{Rows: 24, Columns: 80})
			file, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", terminal.Fd()), os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			before := getMode(t, terminal)
			write(t, user, "typed too early\r")
			read(t, user, "typed too early\r\n")

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			results := make(chan result, 1)
			go func() {
				text := question
				if test.question != "" {
					text = test.question
				}
				answer, err := ask(ctx, file, text, test.visible)
				results <- result{answer, err}
			}()
			if test.question == "" {
				read(t, user, question)
			}
			test.answer(t, user, cancel)
			if got := <-results; got.answer != test.want || !errors.Is(got.err, test.err) {
				t.Errorf("got the answer %q (%v), want %q (%v)", got.answer, got.err, test.want, test.err)
			}
			if after := getMode(t, terminal); after != before {
				t.Errorf("got the mode %+v, want the previous one %+v", after, before)
			}
			// The next program does not get anything that was meant for the question.
			write(t, user, "next\r")
			line := make([]byte, 100)
			if n, err := terminal.Read(line); err != nil || string(line[:n]) != "next\n" {
				t.Errorf("the next program gets %q (%v)", line[:n], err)
			}
		})
	}
}

// TestAskWithoutTerminal is about processes that the user has not started in a terminal.
func TestAskWithoutTerminal(t *testing.T) {
	if _, err := openOwn(); err == nil {
		if !CanAsk() {
			t.Error("the user can be asked in the terminal")
		}
		t.Skip("this test runs in a terminal")
	}
	if CanAsk() {
		t.Error("the user cannot be asked without a terminal")
	}
	if _, err := Ask(t.Context(), "Question: ", true); err == nil {
		t.Error("got an answer without a terminal")
	}
}
