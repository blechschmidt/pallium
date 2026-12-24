package sysutil

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// startOutput returns an Output to which the given text has been written, and the file, which is still open.
func startOutput(t *testing.T, text string) (*Output, *os.File) {
	t.Helper()
	output, file, err := NewOutput()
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
		{"exactly the limit", strings.Repeat("a", outputLimit), strings.Repeat("a", outputLimit)},
		{"long text", strings.Repeat("a", 3*outputLimit) + "end", strings.Repeat("a", outputLimit-3) + "end"},
		{"invalid character", "a\xffb", "a\uFFFDb"},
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
