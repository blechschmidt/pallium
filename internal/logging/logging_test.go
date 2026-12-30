package logging

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/slogtest"
	"time"
)

func TestHandler(t *testing.T) {
	var output strings.Builder
	logger := slog.New(newHandler(&output, slog.LevelInfo))
	logger.Debug("hidden")
	logger.Info("a message")
	logger.With("session", 0).WithGroup("hop").Warn("another", "path", "/a b", "error", errors.New("line 1\nline 2"),
		slog.Group("link", "name", "eth0"), "wait", time.Second, slog.Attr{})
	logger.Log(t.Context(), LevelCritical+1, "critical")
	logger.Log(t.Context(), slog.LevelError+1, "error")
	logger.Info("a file\x1b[2J", "path", "/\x1b[2J")

	want := []string{
		"INFO %d a message",
		`WARNING %d another session=0 hop.path="/a b" hop.error="line 1\nline 2" hop.link.name="eth0" hop.wait=1s`,
		"CRITICAL %d critical",
		"ERROR %d error",
		"INFO %d a file\uFFFD[2J path=\"/\\x1b[2J\"",
	}
	lines := strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n")
	if len(lines) != len(want) {
		t.Fatalf("got %q", lines)
	}
	for i, line := range lines {
		// 2026-01-31 12:34:56,789
		timeText, rest := line[:len(timeFormat)], line[len(timeFormat)+1:]
		logged, err := time.ParseInLocation(timeFormat, timeText, time.Local)
		if err != nil || time.Since(logged) > time.Minute || time.Since(logged) < -time.Second {
			t.Errorf("got the time %q (%v)", timeText, err)
		}
		if want := fmt.Sprintf(want[i], os.Getpid()); rest != want {
			t.Errorf("got %q, want %q", rest, want)
		}
	}
}

// TestSlog checks the general rules for handlers.
func TestSlog(t *testing.T) {
	var output strings.Builder
	err := slogtest.TestHandler(newHandler(&output, slog.LevelDebug), func() (results []map[string]any) {
		for line := range strings.Lines(output.String()) {
			results = append(results, parse(line))
		}
		return results
	})
	if err != nil {
		t.Error(err)
	}
}

// parse converts a line to the format that slogtest expects.
func parse(line string) map[string]any {
	result := make(map[string]any)
	fields := strings.Fields(line)
	if strings.Contains(fields[0], "-") {
		result[slog.TimeKey] = fields[0] + " " + fields[1]
		fields = fields[2:]
	}
	result[slog.LevelKey], result[slog.MessageKey] = fields[0], fields[2]
	for _, attribute := range fields[3:] {
		name, value, _ := strings.Cut(attribute, "=")
		group := result
		groups := strings.Split(name, ".")
		for _, name := range groups[:len(groups)-1] {
			if group[name] == nil {
				group[name] = make(map[string]any)
			}
			group = group[name].(map[string]any)
		}
		group[groups[len(groups)-1]] = strings.Trim(value, `"`)
	}
	return result
}

func TestCurrentLevel(t *testing.T) {
	previous := slog.Default()
	defer slog.SetDefault(previous)
	for _, level := range levels {
		SetUp(level.level)
		if got := CurrentLevel(); got != level.level {
			t.Errorf("got the level %d, want %d", got, level.level)
		}
	}
	slog.SetDefault(slog.New(slog.DiscardHandler))
	if got := CurrentLevel(); got != LevelCritical {
		t.Errorf("got the level %d if there are no messages, want %d", got, LevelCritical)
	}
}

func TestLevels(t *testing.T) {
	names := LevelNames()
	if want := []string{"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}; !slices.Equal(names, want) {
		t.Errorf("got %q, want %q", names, want)
	}
	previous := slog.Level(-100)
	for _, name := range names {
		level, ok := ParseLevel(name)
		if !ok || level <= previous || levelName(level) != name || levelName(level+1) != name {
			t.Errorf("%s: got the level %d (%t)", name, level, ok)
		}
		previous = level
	}
	if _, ok := ParseLevel("info"); ok {
		t.Error("the names are not case-sensitive")
	}
	if got := levelName(-100); got != "DEBUG" {
		t.Errorf("got the name %s for a very low level", got)
	}
}
