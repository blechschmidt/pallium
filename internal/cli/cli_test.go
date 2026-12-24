package cli

import (
	"strings"
	"testing"
)

func TestMainReportsErrors(t *testing.T) {
	var stderr strings.Builder
	if status := Main(nil, &stderr); status != exitFailure {
		t.Errorf("got the exit status %d, want %d", status, exitFailure)
	}
	if message := stderr.String(); !strings.HasPrefix(message, "Error: ") || strings.Count(message, "\n") != 1 {
		t.Errorf("got %q, want one line that starts with Error", message)
	}
}
