package vm

import "testing"

// newTestHarness returns a harness with an empty cache directory.
func newTestHarness(t *testing.T) *Harness {
	t.Helper()
	t.Setenv(CacheEnv, t.TempDir())
	h, err := NewHarness(t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
