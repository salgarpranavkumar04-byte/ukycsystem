package logging

import (
	"io"
	"log/slog"
	"os"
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
	opts := &slog.HandlerOptions{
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
