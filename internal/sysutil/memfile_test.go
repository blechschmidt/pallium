package sysutil

import (
	"os/exec"
	"strings"
	"testing"
)

func TestMemoryFile(t *testing.T) {
	for _, content := range []string{"", "one line\n", strings.Repeat("more than fits into a pipe\n", 10000)} {
		file, err := MemoryFile("test", content)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		cmd := exec.Command("cat")
		cmd.Stdin = file
		if got, err := cmd.Output(); err != nil || string(got) != content {
			t.Errorf("a program has read %d bytes (%v) instead of %d", len(got), err, len(content))
		}
	}
}
