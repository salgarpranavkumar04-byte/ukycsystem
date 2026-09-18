package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// defaultDenylist contains keys that should be scrubbed from all logs.
var defaultDenylist = map[string]bool{
	"applicant_dob": true,
	// Additional PII fields can be added here
}

// NewLogger creates a new JSON logger with PII scrubbing that writes to os.Stdout.
func NewLogger() *slog.Logger {
	return NewLoggerWithWriter(os.Stdout)
}

// NewLoggerWithWriter allows specifying the output writer, which is useful for testing.
func NewLoggerWithWriter(w io.Writer) *slog.Logger {
	return NewLoggerAt(w, slog.LevelInfo)
}

// ParseLevel reads LOG_LEVEL: debug, info, warn or error, in any case.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("LOG_LEVEL must be debug, info, warn or error, not %q", s)
}

// NewLoggerAt is NewLoggerWithWriter at a given level.
func NewLoggerAt(w io.Writer, level slog.Level) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: level,
		// ReplaceAttr intercepts attributes before they are logged.
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if defaultDenylist[a.Key] {
				// Return an empty attribute to discard the field
				return slog.Attr{}
			}
			return a
		},
	}

	// Use JSON format for structured logging
	return slog.New(slog.NewJSONHandler(w, opts))
}
