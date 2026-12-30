// Package logging writes the log messages of all processes of pallium to standard error, each with the time, its level and
// the process ID.
//
// Use the package log/slog for messages, and never log secrets such as the passwords of a profile.
package logging

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strconv"
	"sync"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// LevelCritical is the highest level. pallium itself has no messages with this level, so it hides all of them.
const LevelCritical = slog.LevelError + 4

// timeFormat is the format of the time in front of each message.
const timeFormat = "2006-01-02 15:04:05,000"

// levels contains the names of all levels, starting with the lowest one.
var levels = []struct {
	name  string
	level slog.Level
}{
	{"DEBUG", slog.LevelDebug},
	{"INFO", slog.LevelInfo},
	{"WARNING", slog.LevelWarn},
	{"ERROR", slog.LevelError},
	{"CRITICAL", LevelCritical},
}

// LevelNames returns the names of all levels, starting with the lowest one.
func LevelNames() []string {
	names := make([]string, len(levels))
	for i, level := range levels {
		names[i] = level.name
	}
	return names
}

// ParseLevel returns the level with the given name.
func ParseLevel(name string) (level slog.Level, ok bool) {
	for _, level := range levels {
		if level.name == name {
			return level.level, true
		}
	}
	return 0, false
}

// levelName returns the name of a level, or of the next lower one that has a name.
func levelName(level slog.Level) string {
	name := levels[0].name
	for _, candidate := range levels {
		if level >= candidate.level {
			name = candidate.name
		}
	}
	return name
}

// SetUp makes log/slog write all messages with at least the given level to standard error.
func SetUp(level slog.Level) {
	slog.SetDefault(slog.New(newHandler(os.Stderr, level)))
}

// CurrentLevel returns the lowest level whose messages are visible, whoever has set up log/slog. Other processes can use
// it for their own messages.
func CurrentLevel() slog.Level {
	for _, level := range levels {
		if slog.Default().Enabled(context.Background(), level.level) {
			return level.level
		}
	}
	return LevelCritical
}

// handler implements [slog.Handler].
type handler struct {
	level slog.Level
	// attributes are the ones that all messages have in common, in the format of the output.
	attributes string
	// group is the beginning of the names of further attributes.
	group string

	mu     *sync.Mutex // Other handlers with the same writer have the same one.
	writer io.Writer
}

func newHandler(w io.Writer, level slog.Level) *handler {
	return &handler{level: level, mu: new(sync.Mutex), writer: w}
}

// Enabled implements [slog.Handler].
func (h *handler) Enabled(_ context.Context, level slog.Level) bool { return level >= h.level }

// Handle implements [slog.Handler].
func (h *handler) Handle(_ context.Context, record slog.Record) error {
	var line []byte
	if !record.Time.IsZero() {
		line = append(record.Time.AppendFormat(line, timeFormat), ' ')
	}
	line = append(line, levelName(record.Level)...)
	line = append(line, ' ')
	line = strconv.AppendInt(line, int64(os.Getpid()), 10)
	line = append(line, ' ')
	line = append(line, sysutil.Printable(record.Message)...)
	line = append(line, h.attributes...)
	record.Attrs(func(attribute slog.Attr) bool {
		line = appendAttribute(line, h.group, attribute)
		return true
	})
	line = append(line, '\n')
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.writer.Write(line) // With a single call, the lines of several processes do not mix.
	return err
}

// WithAttrs implements [slog.Handler].
func (h *handler) WithAttrs(attributes []slog.Attr) slog.Handler {
	line := []byte(h.attributes)
	for _, attribute := range attributes {
		line = appendAttribute(line, h.group, attribute)
	}
	result := *h
	result.attributes = string(line)
	return &result
}

// WithGroup implements [slog.Handler].
func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	result := *h
	result.group += name + "."
	return &result
}

// appendAttribute appends an attribute in the format name="value". Quotes make clear where the value ends, and hide
// control characters.
func appendAttribute(line []byte, group string, attribute slog.Attr) []byte {
	value := attribute.Value.Resolve()
	switch {
	case value.Kind() == slog.KindGroup:
		if attribute.Key != "" {
			group += attribute.Key + "."
		}
		for _, member := range value.Group() {
			line = appendAttribute(line, group, member)
		}
		return line
	case attribute.Equal(slog.Attr{}):
		return line
	}
	line = append(line, ' ')
	line = append(line, group+attribute.Key...)
	line = append(line, '=')
	switch value.Kind() {
	case slog.KindInt64, slog.KindUint64, slog.KindFloat64, slog.KindBool, slog.KindDuration:
		return append(line, value.String()...)
	default:
		return strconv.AppendQuote(line, value.String())
	}
}
