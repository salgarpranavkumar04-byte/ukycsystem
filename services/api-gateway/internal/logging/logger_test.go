package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"ukyc/services/api-gateway/internal/tracing"
)

func TestPIIScrubbing(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLoggerWithWriter(&buf)

	logger.Info("test message", "applicant_dob", "1990-01-01", "safe_field", "value")

	var output map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &output); err != nil {
		t.Fatalf("Failed to parse log output: %v", err)
	}

	if _, exists := output["applicant_dob"]; exists {
		t.Error("Expected 'applicant_dob' to be stripped, but it was present in the log output")
	}

	if val, exists := output["safe_field"]; !exists || val != "value" {
		t.Errorf("Expected 'safe_field' to be 'value', got %v", val)
	}
}

// LOG_LEVEL was required and read but never applied: the service logged at
// INFO whatever it was set to (found by the Sprint 1.3 system run).
func TestTheLogLevelIsApplied(t *testing.T) {
	for _, tc := range []struct {
		setting    string
		debugShown bool
		infoShown  bool
	}{
		{"debug", true, true},
		{"INFO", false, true},
		{"warn", false, false},
		{"error", false, false},
	} {
		level, err := ParseLevel(tc.setting)
		if err != nil {
			t.Fatalf("%s: %v", tc.setting, err)
		}
		var buf bytes.Buffer
		logger := NewLoggerAt(&buf, level)
		logger.Debug("debug line")
		logger.Info("info line")
		if got := bytes.Contains(buf.Bytes(), []byte("debug line")); got != tc.debugShown {
			t.Errorf("LOG_LEVEL=%s: debug shown %v, want %v", tc.setting, got, tc.debugShown)
		}
		if got := bytes.Contains(buf.Bytes(), []byte("info line")); got != tc.infoShown {
			t.Errorf("LOG_LEVEL=%s: info shown %v, want %v", tc.setting, got, tc.infoShown)
		}
	}
	if _, err := ParseLevel("verbose"); err == nil {
		t.Fatal("an unknown level was accepted")
	}
}

// A log line written inside a span names the trace it belongs to, so the
// operator who has an error message can reach the timings and the one looking
// at a slow span can reach what it said.
func TestALogLineNamesItsTrace(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	shutdown := tracing.Install(exp, "logging-test")
	defer func() { _ = shutdown(context.Background()) }()

	var buf bytes.Buffer
	log := NewLoggerWithWriter(&buf)

	ctx, span := tracing.Start(context.Background(), "advance")
	log.InfoContext(ctx, "something happened")
	span.End()

	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("the log line is not JSON: %v (%s)", err, buf.String())
	}
	if line["trace_id"] != span.SpanContext().TraceID().String() {
		t.Fatalf("trace_id is %v, want %s", line["trace_id"], span.SpanContext().TraceID())
	}
	if line["span_id"] != span.SpanContext().SpanID().String() {
		t.Fatalf("span_id is %v, want %s", line["span_id"], span.SpanContext().SpanID())
	}
}

// Outside a trace a line is unchanged: nothing is invented, and no empty
// identifier is written that an operator might search for.
func TestALogLineOutsideATraceIsUnchanged(t *testing.T) {
	var buf bytes.Buffer
	NewLoggerWithWriter(&buf).Info("something happened")
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("the log line is not JSON: %v", err)
	}
	if _, ok := line["trace_id"]; ok {
		t.Fatalf("a line outside a trace carries a trace_id: %s", buf.String())
	}
}
