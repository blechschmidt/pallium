package sysutil

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// startOutput returns an Output to which the given text has been written, and the file, which is still open.
func startOutput(t *testing.T, text string) (*Output, *os.File) {
	t.Helper()
	output, file, err := NewOutput(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	if _, err := io.WriteString(file, text); err != nil {
		t.Fatal(err)
	}
	return output, file
}

func TestOutput(t *testing.T) {
	for _, test := range []struct{ name, text, want string }{
		{"nothing", "", ""},
		{"lines", "\n first\nsecond \n\n", "first\nsecond"},
		{"exactly the limit", strings.Repeat("a", hiddenLimit), strings.Repeat("a", hiddenLimit)},
		{"long text", strings.Repeat("a", 3*hiddenLimit) + "end", strings.Repeat("a", hiddenLimit-3) + "end"},
		{"invalid character", "a\xffb", "a\uFFFDb"},
		{"control characters", "\x1b[31mred\x07\r\nnext\tä\u009b", "[31mred\nnext\tä"},
	} {
		t.Run(test.name, func(t *testing.T) {
			output, file := startOutput(t, test.text)
			file.Close()
			if got := output.AfterEnd(); got != test.want {
				t.Errorf("got %d bytes %.100q, want %d bytes %.100q", len(got), got, len(test.want), test.want)
			}
		})
	}
}

func TestPrintable(t *testing.T) {
	for text, want := range map[string]string{
		"":                             "",
		"a line\n\tand ä":              "a line\n\tand ä",
		"\x1b]0;title\x07":             "\uFFFD]0;title\uFFFD",
		"\r\x7f\u009b2J":               "\uFFFD\uFFFD\uFFFD2J",
		"\x9b2J\xff":                   "\uFFFD2J\uFFFD", // the same command for terminals that do not use UTF-8
		"/a\x00b\x1b[31m in a sandbox": "/a\uFFFDb\uFFFD[31m in a sandbox",
	} {
		if got := Printable(text); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}

// lockedBuffer is a writer whose content can be read at any time.
type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// TestOutputForward checks that the user sees at once what a program writes, even if a line is not complete.
func TestOutputForward(t *testing.T) {
	var forwarded lockedBuffer
	output, file, err := NewOutput(&forwarded)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	want := ""
	for _, part := range []string{"first line\n", "Question: ", "answer\n", strings.Repeat("a", 3*outputLimit)} {
		want += part
		if _, err := io.WriteString(file, part); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		if !WaitFor(ctx, time.Millisecond, func() bool { return forwarded.String() == want }) {
			t.Errorf("got %q, want %q", forwarded.String(), want)
		}
		cancel()
	}
	file.Close()
	if got := output.AfterEnd(); got != want[len(want)-outputLimit:] {
		t.Errorf("got %q in the end", got)
	}
}

// TestOutputFlush checks that the user has seen everything as soon as the function returns.
func TestOutputFlush(t *testing.T) {
	var forwarded lockedBuffer
	output, file, err := NewOutput(&forwarded)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	want := ""
	for range 100 {
		if _, err := io.WriteString(file, "line\n"); err != nil {
			t.Fatal(err)
		}
		want += "line\n"
		output.Flush()
		if got := forwarded.String(); got != want {
			t.Fatalf("the user has seen %d bytes, want %d", len(got), len(want))
		}
	}
	file.Close()
	output.AfterEnd()
	output.Flush() // has no effect any more
	if got := forwarded.String(); got != want {
		t.Errorf("the user has seen %q in the end", got)
	}
}

// TestOutputHide checks that the user sees everything that the program has written before the release, and nothing else.
func TestOutputHide(t *testing.T) {
	var forwarded lockedBuffer
	output, file, err := NewOutput(&forwarded)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := io.WriteString(file, "before\n"); err != nil {
		t.Fatal(err)
	}
	if got := string(output.Release()); got != "before\n" {
		t.Errorf("got %q", got)
	}
	if _, err := io.WriteString(file, "after\n"); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if got := output.AfterEnd(); got != "after" {
		t.Errorf("got %q in the end", got)
	}
	if got := forwarded.String(); got != "before\n" {
		t.Errorf("the user has seen %q", got)
	}
}

func TestOutputSecrets(t *testing.T) {
	var forwarded lockedBuffer
	output, file, err := NewOutput(&forwarded, "jane:secret@", "another")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, part := range []string{"socks5://jane:sec", "ret@192.0.2.1, socks5://jane:secret@192.0.2.2\n", "ano", "ther secret\nend an", "other"} {
		if _, err := io.WriteString(file, part); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond) // so that the parts usually arrive one after another
	}
	file.Close()
	const want = "socks5://192.0.2.1, socks5://192.0.2.2\n secret\nend"
	if got := output.AfterEnd(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := strings.TrimSpace(forwarded.String()); got != want {
		t.Errorf("got %q in the terminal, want %q", got, want)
	}
}

// TestOutputRelease checks that everything that the program has written before the call belongs to the result.
func TestOutputRelease(t *testing.T) {
	output, file := startOutput(t, "")
	if got := output.Release(); len(got) != 0 {
		t.Errorf("got %q before the program has written anything", got)
	}
	for i := range 1000 {
		want := strings.Repeat("line\n", i%7*1000)
		if _, err := io.WriteString(file, want); err != nil {
			t.Fatal(err)
		}
		if got := string(output.Release()); got != want {
			t.Fatalf("got %d bytes after %d", len(got), len(want))
		}
	}
	output.Limit(10)
	if _, err := io.WriteString(file, "a long reason"); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if got := output.AfterEnd(); got != "ong reason" {
		t.Errorf("got %q in the end", got)
	}
	if got := string(output.Release()); got != "ong reason" {
		t.Errorf("got %q after the end", got)
	}
}

// TestOutputDescribe checks that an error explains what a program does that has not ended.
func TestOutputDescribe(t *testing.T) {
	output, file := startOutput(t, " waiting\xff\n")
	if got, want := output.Describe("test is not ready").Error(), "test is not ready\nwaiting\uFFFD"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := output.Describe("test is not ready").Error(), "test is not ready"; got != want {
		t.Errorf("got %q without new output, want %q", got, want)
	}
	file.Close()
}

// TestOutputExplain checks that the user only gets the advice if the program has not reported an error.
func TestOutputExplain(t *testing.T) {
	for _, test := range []struct {
		result error
		advice string
		want   string
	}{
		{nil, "", "test has ended without an error\ntext"},
		{nil, "Do this", "test has ended without an error. Do this\ntext"},
		{errors.New("exit status 1"), "Do this", "test has ended: exit status 1\ntext"},
	} {
		output, file := startOutput(t, "text\n")
		file.Close()
		if got := output.Explain("test", test.result, test.advice).Error(); got != test.want {
			t.Errorf("got %q for %v with the advice %q, want %q", got, test.result, test.advice, test.want)
		}
	}
}

func TestProgram(t *testing.T) {
	for name, test := range map[string]struct{ script, want, forwarded string }{
		"failure":   {"echo reason >&2; echo secret; exit 3", "test has ended: exit status 3\nreason", "reason\n\n"},
		"success":   {"echo output", "test has ended without an error\noutput", "output\n"},
		"no output": {"exit 4", "test has ended: exit status 4", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var forwarded lockedBuffer
			p, err := StartProgram(exec.Command("sh", "-c", test.script), "test", Start, &forwarded, "secret")
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Wait(); err == nil || err.Error() != test.want {
				t.Errorf("got the error %v, want %s", err, test.want)
			}
			if got := forwarded.String(); got != test.forwarded || p.Name() != "test" {
				t.Errorf("got %q in the terminal, want %q", got, test.forwarded)
			}
		})
	}
	if p, err := StartProgram(exec.Command("/nonexistent/program"), "test", Start, nil); err == nil {
		p.Stop(0)
		t.Error("no error for a missing program")
	}
}

// TestOutputOpen checks that a program that has started others in the background does not delay the error message much.
func TestOutputOpen(t *testing.T) {
	t.Parallel()
	output, _ := startOutput(t, "text")
	begin := time.Now()
	if got := output.AfterEnd(); got != "text" {
		t.Errorf("got %q, want text", got)
	}
	if duration := time.Since(begin); duration < outputDelay || duration > outputDelay+10*time.Second {
		t.Errorf("this has taken %v instead of %v", duration, outputDelay)
	}
}
