package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"go.opentelemetry.io/otel/trace"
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

	// Use JSON format for structured logging, with the trace a line belongs to
	// attached where there is one.
	return slog.New(correlated{slog.NewJSONHandler(w, opts)})
}

// correlated adds the trace and span a log line was written inside.
//
// A trace that cannot be found from a log line, and a log line that cannot be
// found from a trace, are two tools instead of one: the operator who has an
// error message has no way to the timings, and the operator looking at a slow
// span has no way to what it said. Two identifiers close that, and both are
// random numbers the platform generated — there is nothing of the customer in
// either.
type correlated struct{ slog.Handler }

func (c correlated) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}
	return c.Handler.Handle(ctx, r)
}

func (c correlated) WithAttrs(attrs []slog.Attr) slog.Handler {
	return correlated{c.Handler.WithAttrs(attrs)}
}

func (c correlated) WithGroup(name string) slog.Handler {
	return correlated{c.Handler.WithGroup(name)}
}
