package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/service"
)

// A sweep that panics or fails must not take the others down with it: the
// deadlines the other sweeps enforce are the only thing that ends a session, a
// consent or a retention period.
func TestOneBrokenJobDoesNotStopTheOthers(t *testing.T) {
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var panics, failures, healthy atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	jobs := []service.Job{
		{Name: "panicking", Every: time.Millisecond, Run: func(context.Context) (int, error) {
			panics.Add(1)
			panic("the database went away")
		}},
		{Name: "failing", Every: time.Millisecond, Run: func(context.Context) (int, error) {
			failures.Add(1)
			return 2, fsm.PreconditionFailed("LEGAL_HOLD", "material %s is held", "m-1")
		}},
		{Name: "healthy", Every: time.Millisecond, Run: func(context.Context) (int, error) {
			if healthy.Add(1) >= 3 {
				cancel()
			}
			return 1, nil
		}},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		service.RunJobs(ctx, jobs, logger)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunJobs did not stop when its context was cancelled")
	}

	if panics.Load() < 2 || failures.Load() < 2 || healthy.Load() < 3 {
		t.Fatalf("ran: %d panicking, %d failing, %d healthy; each job runs again after the last one's trouble",
			panics.Load(), failures.Load(), healthy.Load())
	}

	// What the operator sees names the job and the error's class, never the
	// error text: a sweep's error can quote a record.
	var sawPanic, sawFailure bool
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %s", line)
		}
		switch entry["job"] {
		case "panicking":
			sawPanic = true
		case "failing":
			sawFailure = true
			if entry["error_class"] != "PRECONDITION_FAILED" {
				t.Fatalf("failing job logged %v, want the error's class", entry["error_class"])
			}
			if strings.Contains(line, "m-1") {
				t.Fatalf("the log quotes the record the sweep was working on: %s", line)
			}
		}
	}
	if !sawPanic || !sawFailure {
		t.Fatalf("logs did not report both the panic and the failure: %s", logs)
	}
}

func TestAnUnclassifiedErrorLogsAsInternal(t *testing.T) {
	logs := &bytes.Buffer{}
	ctx, cancel := context.WithCancel(context.Background())
	var runs atomic.Int64
	jobs := []service.Job{{Name: "sweep", Every: time.Millisecond, Run: func(context.Context) (int, error) {
		if runs.Add(1) > 1 {
			// Cancelled on the second run, so the first run's failure is
			// logged: an error that is only the shutdown is not reported.
			cancel()
			return 0, context.Canceled
		}
		return 0, errors.New("connection refused to 10.0.0.4:5432")
	}}}
	service.RunJobs(ctx, jobs, slog.New(slog.NewJSONHandler(logs, nil)))

	if !strings.Contains(logs.String(), `"error_class":"INTERNAL"`) || strings.Contains(logs.String(), "10.0.0.4") {
		t.Fatalf("logs: %s", logs)
	}
	if n := strings.Count(logs.String(), `"job":"sweep"`); n != 1 {
		t.Fatalf("%d lines logged; the shutdown itself is not a failure: %s", n, logs)
	}
}

// A sweep interrupted by the shutdown is not a fault, and is not reported as
// one: an operator reading the logs after a restart would otherwise chase an
// error that was only the process stopping. It is also not reported as work
// done — it failed, whatever it moved first.
func TestAJobCutShortByShutdownIsNotReported(t *testing.T) {
	logs := &bytes.Buffer{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	service.RunJobs(ctx, []service.Job{{Name: "sweep", Every: time.Hour, Run: func(context.Context) (int, error) {
		return 2, context.Canceled
	}}}, slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	if logs.Len() != 0 {
		t.Fatalf("a run interrupted by the shutdown logged: %s", logs)
	}
}
