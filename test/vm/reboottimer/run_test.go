package reboottimer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeTimer records the calls of Run and simulates failures.
type fakeTimer struct {
	events []string
	armed  time.Duration // 0 if the timer is not armed

	armErr       error
	cancelErr    error
	ignoreArm    bool          // arm succeeds, but the timer is not active
	ignoreCancel bool          // cancel succeeds, but the timer is still active
	delay        time.Duration // the timer expires later than requested
	fires        bool          // the time is over before the timer is cancelled
	fired        bool
}

func (f *fakeTimer) arm(_ context.Context, after time.Duration) error {
	f.events = append(f.events, "arm")
	if f.armErr == nil && !f.ignoreArm {
		f.armed = after + f.delay
	}
	return f.armErr
}

func (f *fakeTimer) remaining(context.Context) (time.Duration, error) {
	switch {
	case f.fired:
		return 0, errFired
	case f.armed == 0:
		return 0, ErrNotArmed
	default:
		return f.armed, nil
	}
}

func (f *fakeTimer) cancel(context.Context) error {
	f.events = append(f.events, "cancel")
	if f.fires {
		// systemctl can also succeed if the timer has fired already.
		f.armed, f.fired = 0, true
	}
	if f.cancelErr == nil && !f.ignoreCancel {
		f.armed = 0
	}
	return f.cancelErr
}

// listen returns a check for a local server, and a function that stops the server.
func listen(t *testing.T) (Check, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	check, err := ParseCheck("tcp://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return check, func() { l.Close() }
}

// patience is how long a check of a connection that works may take. It usually succeeds at once, but not on a slow computer.
const patience = 30 * time.Second

func TestRun(t *testing.T) {
	armedElsewhere := errors.New("unit already loaded")
	tests := []struct {
		name       string
		timer      fakeTimer
		script     string
		offline    bool // the connection does not work before the test
		after      time.Duration
		wantStatus int
		wantRun    bool // whether the command runs
		wantEvents []string
		wantArmed  bool // whether the timer is armed at the end
		wantLog    string
	}{
		{
			name:       "success cancels the timer",
			wantRun:    true,
			wantEvents: []string{"arm", "cancel"},
			wantLog:    "The reboot timer is cancelled",
		},
		{
			name:       "failure of the test cancels the timer if the connection works",
			script:     "exit 3",
			wantStatus: 3,
			wantRun:    true,
			wantEvents: []string{"arm", "cancel"},
			wantLog:    "The reboot timer is cancelled",
		},
		{
			name:       "test killed by a signal",
			script:     "kill -KILL $$",
			wantStatus: 137,
			wantRun:    true,
			wantEvents: []string{"arm", "cancel"},
		},
		{
			name:       "timer cannot be armed",
			timer:      fakeTimer{armErr: errors.New("access denied")},
			wantStatus: ExitRefused,
			wantEvents: []string{"arm"},
			wantLog:    "could not be armed: access denied",
		},
		{
			name:       "timer of another test stays armed",
			timer:      fakeTimer{armErr: armedElsewhere, armed: time.Minute},
			wantStatus: ExitRefused,
			wantEvents: []string{"arm"},
			wantArmed:  true,
			wantLog:    "another reboot timer is armed, which restarts the system in 1m0s",
		},
		{
			name:       "timer is not active after it was armed",
			timer:      fakeTimer{ignoreArm: true},
			wantStatus: ExitRefused,
			wantEvents: []string{"arm", "cancel"},
			wantLog:    "could not be confirmed",
		},
		{
			name:       "timer would fire too late",
			timer:      fakeTimer{delay: time.Hour},
			wantStatus: ExitRefused,
			wantEvents: []string{"arm", "cancel"},
			wantLog:    "expires in 1h1m0s instead of 1m0s",
		},
		{
			name:       "timer cannot be cancelled",
			timer:      fakeTimer{cancelErr: errors.New("access denied")},
			wantStatus: ExitRebooting,
			wantRun:    true,
			wantEvents: []string{"arm", "cancel"},
			wantArmed:  true,
			wantLog:    "could not be cancelled: access denied",
		},
		{
			name:       "timer is still active after it was cancelled",
			timer:      fakeTimer{ignoreCancel: true},
			wantStatus: ExitRebooting,
			wantRun:    true,
			wantEvents: []string{"arm", "cancel"},
			wantArmed:  true,
			wantLog:    "could not be cancelled: it is still active",
		},
		{
			name:       "test takes too long",
			timer:      fakeTimer{fires: true},
			wantStatus: ExitRebooting,
			wantRun:    true,
			wantEvents: []string{"arm", "cancel"},
			wantLog:    "The reboot timer has fired. The system is restarting.",
		},
		{
			name:       "no connection before the test",
			offline:    true,
			wantStatus: ExitRefused,
			wantLog:    "the connection does not work",
		},
		{
			name:       "too little time",
			after:      time.Second,
			wantStatus: ExitRefused,
			wantLog:    "at least 10s",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			check, stop := listen(t)
			checkTimeout := patience
			if test.offline {
				stop()
				checkTimeout = 50 * time.Millisecond
			}
			marker := filepath.Join(t.TempDir(), "marker")
			var log strings.Builder
			timer := test.timer
			opts := Options{
				After:        time.Minute,
				Checks:       []Check{check},
				CheckTimeout: checkTimeout,
				Logf:         func(format string, args ...any) { fmt.Fprintf(&log, format+"\n", args...) },
				timer:        &timer,
			}
			if test.after != 0 {
				opts.After = test.after
			}
			status := Run(t.Context(), opts, []string{"sh", "-c", "touch " + marker + "; " + test.script})
			if status != test.wantStatus {
				t.Errorf("status = %d, want %d", status, test.wantStatus)
			}
			if _, err := os.Stat(marker); (err == nil) != test.wantRun {
				t.Errorf("command has run: %v, want %v", err == nil, test.wantRun)
			}
			if !slices.Equal(timer.events, test.wantEvents) {
				t.Errorf("events = %v, want %v", timer.events, test.wantEvents)
			}
			if armed := timer.armed != 0; armed != test.wantArmed {
				t.Errorf("armed = %v, want %v", armed, test.wantArmed)
			}
			if !strings.Contains(log.String(), test.wantLog) {
				t.Errorf("log does not contain %q:\n%s", test.wantLog, &log)
			}
		})
	}
}

// If the connection is lost during the test, the timer must not be cancelled.
func TestRunConnectionLost(t *testing.T) {
	kept, _ := listen(t)
	lost, stop := listen(t)
	timer := &fakeTimer{}
	fifo := filepath.Join(t.TempDir(), "started")
	go func() {
		// The command waits until the server has stopped.
		for {
			if _, err := os.Stat(fifo); err == nil {
				stop()
				os.WriteFile(fifo+".stopped", nil, 0o600)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	var log strings.Builder
	status := Run(t.Context(), Options{
		After:  time.Minute,
		Checks: []Check{kept, lost},
		// Before the command, both connections have to work within this time. Afterwards, the lost one fails until it is over.
		CheckTimeout: 2 * time.Second,
		Logf:         func(format string, args ...any) { fmt.Fprintf(&log, format+"\n", args...) },
		timer:        timer,
	}, []string{"sh", "-c", "touch " + fifo + "; until [ -e " + fifo + ".stopped ]; do sleep 0.01; done"})
	if status != ExitRebooting {
		t.Errorf("status = %d, want %d", status, ExitRebooting)
	}
	if timer.armed == 0 || slices.Contains(timer.events, "cancel") {
		t.Errorf("the timer was cancelled: %v", timer.events)
	}
	if !strings.Contains(log.String(), "stays armed. The system restarts in 1m0s") {
		t.Errorf("the log does not say when the system restarts:\n%s", &log)
	}
	if !strings.Contains(log.String(), "connection is lost: "+lost.String()) || strings.Contains(log.String(), kept.String()) {
		t.Errorf("the log does not name the lost connection:\n%s", &log)
	}
}

func TestRunWithoutChecks(t *testing.T) {
	timer := &fakeTimer{}
	opts := Options{After: time.Minute, Logf: t.Logf, timer: timer}
	if status := Run(t.Context(), opts, []string{"true"}); status != ExitRefused {
		t.Errorf("status = %d, want %d", status, ExitRefused)
	}
	if timer.events != nil {
		t.Errorf("events = %v, want none", timer.events)
	}
}

func TestRunMissingCommand(t *testing.T) {
	check, _ := listen(t)
	timer := &fakeTimer{}
	opts := Options{After: time.Minute, Checks: []Check{check}, CheckTimeout: patience, Logf: t.Logf, timer: timer}
	for _, command := range [][]string{nil, {"pallium-command-that-does-not-exist"}} {
		if status := Run(t.Context(), opts, command); status != ExitRefused {
			t.Errorf("status of %v = %d, want %d", command, status, ExitRefused)
		}
	}
	if timer.events != nil {
		t.Errorf("events = %v, want none", timer.events)
	}
}

// A signal ends the command, but the connection is still checked and the timer is cancelled.
func TestRunForwardsSignals(t *testing.T) {
	check, _ := listen(t)
	timer := &fakeTimer{}
	opts := Options{After: time.Minute, Checks: []Check{check}, CheckTimeout: patience, Logf: t.Logf, timer: timer}
	if status := Run(t.Context(), opts, []string{"sh", "-c", "kill -TERM $PPID; exec sleep 30"}); status != 143 {
		t.Errorf("status = %d, want 143", status)
	}
	if want := []string{"arm", "cancel"}; !slices.Equal(timer.events, want) {
		t.Errorf("events = %v, want %v", timer.events, want)
	}
}

func TestParseCheck(t *testing.T) {
	for _, s := range []string{"tcp://192.0.2.1:22", "tcp://[2001:db8::1]:22", "http://example.com", "https://example.com:8443/x"} {
		check, err := ParseCheck(s)
		if err != nil {
			t.Errorf("ParseCheck(%q): %v", s, err)
		} else if check.String() != s {
			t.Errorf("ParseCheck(%q) = %v", s, check)
		}
	}
	for _, s := range []string{"", "example.com:22", "tcp://192.0.2.1", "tcp://:22", "tcp://192.0.2.1:22/x", "udp://192.0.2.1:53", "http://"} {
		if check, err := ParseCheck(s); err == nil {
			t.Errorf("ParseCheck(%q) = %v, want an error", s, check)
		}
	}
	if check, err := ParseCheck("https://user:secret@example.com"); err != nil || strings.Contains(check.String(), "secret") {
		t.Errorf("the password is not hidden: %v, %v", check, err)
	}
}

func TestCheckHTTP(t *testing.T) {
	// The status does not matter, because every answer proves that the connection works.
	server := httptest.NewServer(http.NotFoundHandler())
	check, err := ParseCheck(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := check.attempt(t.Context()); err != nil {
		t.Errorf("check failed: %v", err)
	}
	server.Close()
	if err := check.attempt(t.Context()); err == nil {
		t.Error("check succeeded although the server is stopped")
	}
}

func TestParseTimeSpan(t *testing.T) {
	tests := map[string]time.Duration{
		"1min 40.123456s":   100*time.Second + 123456*time.Microsecond,
		"2h 3min 4s":        2*time.Hour + 3*time.Minute + 4*time.Second,
		"59.900ms":          59900 * time.Microsecond,
		"250us":             250 * time.Microsecond,
		"1w 2d":             9 * 24 * time.Hour,
		"1y 1month 1d":      31557600*time.Second + 2629800*time.Second + 24*time.Hour,
		"1h 13min 9.94151s": time.Hour + 13*time.Minute + 9941510*time.Microsecond,
	}
	for s, want := range tests {
		if got, err := parseTimeSpan(s); err != nil || (got-want).Abs() > time.Microsecond {
			t.Errorf("parseTimeSpan(%q) = %v, %v, want %v", s, got, err, want)
		}
	}
	for _, s := range []string{"", "infinity", "[not set]", "5", "s", "1x", "1.2.3s"} {
		if got, err := parseTimeSpan(s); err == nil {
			t.Errorf("parseTimeSpan(%q) = %v, want an error", s, got)
		}
	}
}

func TestRemainingFromProperties(t *testing.T) {
	properties := map[string]string{"ActiveState": "active", "SubState": "waiting", "NextElapseUSecMonotonic": "1min 40s"}
	if got, err := remainingFromProperties(properties, 90*time.Second); err != nil || got != 10*time.Second {
		t.Errorf("remaining = %v, %v, want 10s", got, err)
	}
	for name, change := range map[string]map[string]string{
		"unit does not exist": {"ActiveState": "inactive", "SubState": "dead", "NextElapseUSecMonotonic": ""},
		"timer has fired":     {"SubState": "running"},
		"no time":             {"NextElapseUSecMonotonic": "infinity"},
		"time has passed":     {"NextElapseUSecMonotonic": "1min 30s"},
	} {
		p := map[string]string{"ActiveState": "active", "SubState": "waiting", "NextElapseUSecMonotonic": "1min 40s"}
		for k, v := range change {
			p[k] = v
		}
		if got, err := remainingFromProperties(p, 90*time.Second); !errors.Is(err, ErrNotArmed) {
			t.Errorf("%s: remaining = %v, %v, want ErrNotArmed", name, got, err)
		}
	}
}
