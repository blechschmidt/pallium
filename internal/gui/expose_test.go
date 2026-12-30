package gui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

func TestShareAccess(t *testing.T) {
	for name, test := range map[string]struct {
		state    string // content of the file that a killed session has left behind
		listed   bool   // whether the server already accepts the user
		sessions []int  // The sessions start in the order of their numbers. This is the order in which they end.
		want     []bool // whether the server accepts the user after each of these ends
	}{
		"one":                {"", false, []int{0}, []bool{false}},
		"second ends first":  {"", false, []int{1, 0}, []bool{true, false}},
		"first ends first":   {"", false, []int{0, 1}, []bool{true, false}},
		"entry of the user":  {"", true, []int{0, 1}, []bool{true, true}},
		"killed":             {"added", true, []int{0, 1}, []bool{true, false}},
		"killed, new server": {"added", false, []int{0}, []bool{false}},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "x11")
			if test.state != "" {
				if err := os.WriteFile(path, []byte(test.state), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			listed := test.listed
			check := func() error {
				if !listed {
					return refusedError{"No protocol specified"}
				}
				return nil
			}
			change := func(_ context.Context, action byte) error {
				listed = action == hostInsert
				return nil
			}
			cleanups := make([]sysutil.Cleanup, len(test.sessions))
			for i := range cleanups {
				if err := shareAccess(t.Context(), path, check, change, &cleanups[i]); err != nil || !listed {
					t.Fatalf("session %d has no access (%v)", i, err)
				}
			}
			var got []bool
			for _, i := range test.sessions {
				if err := cleanups[i].Run(); err != nil {
					t.Error(err)
				}
				got = append(got, listed)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("access after the ends of the sessions: got %v, want %v", got, test.want)
			}
			if _, err := os.Lstat(path); !errors.Is(err, unix.ENOENT) {
				t.Errorf("the file still exists (%v)", err)
			}
		})
	}

	t.Run("many sessions", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "x11")
		var listed atomic.Bool
		check := func() error {
			if !listed.Load() {
				return refusedError{"No protocol specified"}
			}
			return nil
		}
		change := func(_ context.Context, action byte) error {
			listed.Store(action == hostInsert)
			return nil
		}
		var sessions sync.WaitGroup
		for range 4 {
			sessions.Go(func() {
				for range 200 {
					cleanup := new(sysutil.Cleanup)
					if err := shareAccess(t.Context(), path, check, change, cleanup); err != nil || !listed.Load() {
						t.Errorf("no access during a session (%v)", err)
					}
					if err := cleanup.Run(); err != nil {
						t.Error(err)
					}
				}
			})
		}
		sessions.Wait()
		if _, err := os.Lstat(path); !errors.Is(err, unix.ENOENT) || listed.Load() {
			t.Errorf("the server still accepts the user: %v, or the file still exists (%v)", listed.Load(), err)
		}
	})

	t.Run("errors", func(t *testing.T) {
		directory := t.TempDir()
		problem, refused := errors.New("the problem"), refusedError{"No protocol specified"}
		for name, test := range map[string]struct {
			path          string
			check, change error
			want          error
			wantChanges   string
		}{
			"no directory":      {path: "missing/x11", want: unix.ENOENT},
			"no connection":     {path: "x11", check: problem, change: unix.EBADF, want: problem},
			"no right":          {path: "x11", check: refused, change: problem, want: problem, wantChanges: "insert delete "},
			"end of the server": {path: "x11", check: refused, wantChanges: "insert delete "},
		} {
			t.Run(name, func(t *testing.T) {
				changes, path := "", filepath.Join(directory, test.path)
				change := func(ctx context.Context, action byte) error {
					if action == hostInsert {
						changes += "insert "
						return test.change
					}
					changes += "delete "
					return unix.ECONNREFUSED // This does not matter to anybody at the end of the session.
				}
				cleanup := new(sysutil.Cleanup)
				if err := shareAccess(t.Context(), path, func() error { return test.check }, change, cleanup); !errors.Is(err, test.want) {
					t.Errorf("got the error %v, want %v", err, test.want)
				}
				if err := cleanup.Run(); err != nil {
					t.Error(err)
				}
				if changes != test.wantChanges {
					t.Errorf("got the changes %q, want %q", changes, test.wantChanges)
				}
			})
		}
		if entries, err := os.ReadDir(directory); err != nil || len(entries) > 0 {
			t.Errorf("there are still files: %v (%v)", entries, err)
		}
	})
}
