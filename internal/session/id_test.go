package session

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestDirectoryNames makes sure that the names do not change. Otherwise, a new version of pallium could not find the sessions of
// the previous one.
func TestDirectoryNames(t *testing.T) {
	for _, test := range []struct {
		location string // of the profile
		session  int
		want     string
	}{
		{
			"file:///etc/pallium/profiles/tor.json", 0,
			"/run/pallium/profile_pmOXu3OG0mg0MuKIwVhfWzS2si0k3o2Vt_GjGDuqj1tb0/session_0",
		},
		{
			"file:///home/jane/.config/pallium/profiles/a b.json", 12,
			"/run/pallium/profile_pmnPNmJzkY3ZS5FhRrqswLFry9vof5PKlwh_QJoEPZvVU/session_12",
		},
		{
			"file:///tmp/ü.json", 0,
			"/run/pallium/profile_pmTO3kAZbgn0mwDdeCH7kf6qfsMfXa13F1tn1wN8l2h4g/session_0",
		},
	} {
		if got := NewProfileDir("/run/pallium", test.location).Session(test.session); string(got) != test.want {
			t.Errorf("%s: got the directory %s, want %s", test.location, got, test.want)
		}
	}
}

func TestIndexes(t *testing.T) {
	runtimeDir := t.TempDir()
	profileDir := NewProfileDir(runtimeDir, "file:///tor.json")
	if indexes, err := profileDir.indexes(); err != nil || len(indexes) > 0 {
		t.Errorf("got (%v, %v) without a directory, want no sessions", indexes, err)
	}
	for _, name := range []string{"session_10", "session_2", "session_0", "session_", "session_x", "session_-1", "7"} {
		if err := os.MkdirAll(filepath.Join(string(profileDir), name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	indexes, err := profileDir.indexes()
	if want := []int{0, 2, 10}; err != nil || !reflect.DeepEqual(indexes, want) {
		t.Errorf("got (%v, %v), want %v", indexes, err, want)
	}
	for _, index := range indexes {
		if info, err := os.Stat(string(profileDir.Session(index))); err != nil || !info.IsDir() {
			t.Errorf("session %d has no directory: %v", index, err)
		}
	}

	file := filepath.Join(runtimeDir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ProfileDir(file).indexes(); err == nil {
		t.Error("no error for a file in place of the directory")
	}
}
