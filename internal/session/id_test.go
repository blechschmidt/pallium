package session

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestSessionID compares the names with those of the Python version, so that both use the same ones.
func TestSessionID(t *testing.T) {
	for _, test := range []struct {
		location   string // of the profile
		profileDir string
		session    int
		sessionID  string
		interfaces map[int]string
	}{
		{
			"file:///etc/pallium/profiles/tor.json",
			"/run/pallium/profile_pmOXu3OG0mg0MuKIwVhfWzS2si0k3o2Vt_GjGDuqj1tb0", 0,
			"pmtooR2GE8wlp6FsguQp3XFJqcKi_1kM5EIpuQxNPMfiU", map[int]string{0: "pmtooR2GE80", 31: "pmtooR2GE831"},
		},
		{
			"file:///etc/pallium/profiles/tor.json",
			"/run/pallium/profile_pmOXu3OG0mg0MuKIwVhfWzS2si0k3o2Vt_GjGDuqj1tb0", 12,
			"pmDjsf4gsLpqmDtFK78tsZupt704eOkwWekQYjMgopePg", map[int]string{0: "pmDjsf4gsL0", 31: "pmDjsf4gsL31"},
		},
		{
			"file:///home/jane/.config/pallium/profiles/a b.json",
			"/run/pallium/profile_pmnPNmJzkY3ZS5FhRrqswLFry9vof5PKlwh_QJoEPZvVU", 0,
			"pm9Zfo0StRDQADFlh2ySjLojskx31_-JCiFJLo2OHT_To", map[int]string{0: "pm9Zfo0StR0", 31: "pm9Zfo0StR31"},
		},
		{
			"file:///tmp/ü.json",
			"/run/pallium/profile_pmTO3kAZbgn0mwDdeCH7kf6qfsMfXa13F1tn1wN8l2h4g", 0,
			"pm4sAWgNaYJUNpP2V64xe4B-vryYDGvEfk4t6E-9d0bhs", map[int]string{0: "pm4sAWgNaY0", 31: "pm4sAWgNaY31"},
		},
	} {
		profileDir := NewProfileDir("/run/pallium", test.location)
		if string(profileDir) != test.profileDir {
			t.Errorf("%s: got the directory %s, want %s", test.location, profileDir, test.profileDir)
		}
		id := profileDir.Session(test.session).ID()
		if id.String() != test.sessionID {
			t.Errorf("%s, session %d: got the ID %s, want %s", test.location, test.session, id, test.sessionID)
		}
		for index, want := range test.interfaces {
			if got := id.InterfaceName(index); got != want {
				t.Errorf("%s, session %d: got the interface %s, want %s", test.location, test.session, got, want)
			}
		}
	}
}

func TestInterfaceNameLength(t *testing.T) {
	const maximum = 15 // the limit of Linux
	if got := NewID("").InterfaceName(99999); len(got) != maximum {
		t.Errorf("the name %s has %d bytes, want %d", got, len(got), maximum)
	}
}

func TestSessions(t *testing.T) {
	runtimeDir := t.TempDir()
	profileDir := NewProfileDir(runtimeDir, "file:///tor.json")
	if indexes, err := profileDir.Sessions(); err != nil || len(indexes) > 0 {
		t.Errorf("got (%v, %v) without a directory, want no sessions", indexes, err)
	}
	for _, name := range []string{"session_10", "session_2", "session_0", "session_", "session_x", "session_-1", "7"} {
		if err := os.MkdirAll(filepath.Join(string(profileDir), name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	indexes, err := profileDir.Sessions()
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
	if _, err := ProfileDir(file).Sessions(); err == nil {
		t.Error("no error for a file in place of the directory")
	}
}
