// Package reboottimer runs a command under a timer that restarts the system.
//
// A test that routes all traffic of a system can cut its network connection. Nobody can then log in to repair a remote
// machine, but a restart removes the routes, rules and interfaces that the test has created. The timer is a dead man's
// switch: it belongs to systemd, so it fires even if the test hangs or if the process that armed it was killed. It is
// cancelled only after the network connection has been checked.
package reboottimer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Unit is the name of the timer and of the service that it starts, without their suffixes. The name is fixed, so that
// only one timer can be armed at a time and tests can find it.
const Unit = "pallium-reboot-timer"

// rebootScript restarts the system. If the regular way does not work, for example because a service cannot be stopped,
// it uses more and more force. It must not contain "$", which systemd would replace.
const rebootScript = `echo "The test has not cancelled this timer in time. Restarting the system."
timeout 30 systemctl reboot
sleep 120
echo "The system is still running. Restarting it without stopping the services."
timeout 30 systemctl reboot --force
sleep 30
systemctl reboot --force --force`

// accuracy is how late the timer may fire. The default of systemd is one minute.
const accuracy = time.Second

// ErrNotArmed is returned if no reboot timer is active.
var ErrNotArmed = errors.New("no reboot timer is armed")

// errFired is returned if the time is over.
var errFired = errors.New("the reboot timer has fired, so the system is restarting")

// timer is the part of systemd that Run needs. Unit tests replace it.
type timer interface {
	// arm starts the timer. It fails if a timer is already armed.
	arm(ctx context.Context, after time.Duration) error
	// remaining returns the time until the timer fires, or ErrNotArmed, or errFired.
	remaining(ctx context.Context) (time.Duration, error)
	// cancel stops the timer.
	cancel(ctx context.Context) error
}

// systemd implements timer with transient units.
type systemd struct{}

func (systemd) arm(ctx context.Context, after time.Duration) error {
	if os.Geteuid() != 0 {
		return errors.New("only root can restart the system")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("the system was not started with systemd")
	}
	_, err := run(ctx, "systemd-run", "--quiet",
		"--unit="+Unit,
		"--description=Restart the system unless a test cancels this timer",
		"--on-active="+strconv.FormatInt(after.Milliseconds(), 10)+"ms",
		"--timer-property=AccuracySec="+strconv.FormatInt(accuracy.Milliseconds(), 10)+"ms",
		// Without this, systemd would stop the script at the beginning of the shutdown.
		"--property=DefaultDependencies=no",
		"/bin/sh", "-c", rebootScript)
	return err
}

func (systemd) remaining(ctx context.Context) (time.Duration, error) {
	return Remaining(ctx)
}

func (systemd) cancel(ctx context.Context) error {
	_, err := run(ctx, "systemctl", "stop", Unit+".timer")
	return err
}

// Remaining returns the time until the reboot timer restarts the system. If no timer is armed, the error is
// ErrNotArmed. It does not need root privileges.
func Remaining(ctx context.Context) (time.Duration, error) {
	p, err := unitProperties(ctx, Unit+".timer", "ActiveState", "SubState", "NextElapseUSecMonotonic")
	if err != nil {
		return 0, err
	}
	remaining, err := remainingFromProperties(p, monotonicTime())
	if err != nil {
		// The timer starts this service when it fires.
		service, serviceErr := unitProperties(ctx, Unit+".service", "ActiveState")
		if serviceErr != nil {
			return 0, serviceErr
		}
		if service["ActiveState"] != "inactive" {
			return 0, errFired
		}
	}
	return remaining, err
}

// remainingFromProperties interprets the properties of the timer unit. now is the time since the system was started.
func remainingFromProperties(p map[string]string, now time.Duration) (time.Duration, error) {
	if p["ActiveState"] != "active" || p["SubState"] != "waiting" {
		return 0, fmt.Errorf("%w: %s.timer is %s (%s)", ErrNotArmed, Unit, p["ActiveState"], p["SubState"])
	}
	next, err := parseTimeSpan(p["NextElapseUSecMonotonic"])
	if err != nil {
		return 0, fmt.Errorf("%w: unknown time of expiry: %w", ErrNotArmed, err)
	}
	if next <= now {
		return 0, fmt.Errorf("%w: %s.timer has already expired", ErrNotArmed, Unit)
	}
	return next - now, nil
}

// unitProperties returns the requested properties of a unit. Units that do not exist are inactive.
func unitProperties(ctx context.Context, unit string, names ...string) (map[string]string, error) {
	out, err := run(ctx, "systemctl", "show", "--property="+strings.Join(names, ","), unit)
	if err != nil {
		return nil, err
	}
	properties := make(map[string]string)
	for line := range strings.Lines(out) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			properties[name] = value
		}
	}
	return properties, nil
}

// timeUnits are the units in which systemctl prints time spans.
var timeUnits = map[string]time.Duration{
	"us":    time.Microsecond,
	"ms":    time.Millisecond,
	"s":     time.Second,
	"min":   time.Minute,
	"h":     time.Hour,
	"d":     24 * time.Hour,
	"w":     7 * 24 * time.Hour,
	"month": 2629800 * time.Second,
	"y":     31557600 * time.Second,
}

// parseTimeSpan parses a time span as printed by systemctl, such as "1h 2min 3.456789s".
func parseTimeSpan(s string) (time.Duration, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, errors.New("empty time span")
	}
	var total time.Duration
	for _, field := range fields {
		i := strings.IndexFunc(field, func(r rune) bool { return r != '.' && (r < '0' || r > '9') })
		if i <= 0 {
			return 0, fmt.Errorf("invalid time span %q", s)
		}
		value, err := strconv.ParseFloat(field[:i], 64)
		unit, ok := timeUnits[field[i:]]
		if err != nil || !ok {
			return 0, fmt.Errorf("invalid time span %q", s)
		}
		total += time.Duration(value * float64(unit))
	}
	return total, nil
}

// monotonicTime returns the clock that systemd uses for the timer.
func monotonicTime() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		panic(err) // cannot fail with a valid clock
	}
	return time.Duration(ts.Nano())
}

// run executes a program of systemd and returns its standard output.
func run(ctx context.Context, name string, args ...string) (string, error) {
	// A broken service manager must not block the test forever.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if message := strings.TrimSpace(stderr.String()); message != "" {
			err = fmt.Errorf("%w: %s", err, message)
		}
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return stdout.String(), nil
}
