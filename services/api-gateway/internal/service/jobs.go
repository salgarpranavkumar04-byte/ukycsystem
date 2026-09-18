package service

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Job is timer-driven work: a sweep that finds due items and moves them on.
type Job struct {
	Name  string
	Every time.Duration
	// Run handles one batch and reports how many items it moved.
	Run func(ctx context.Context) (int, error)
}

// RunJobs runs every job on its interval until ctx ends. A job that fails or
// panics is logged and runs again next interval; one broken sweep must not stop
// the others.
func RunJobs(ctx context.Context, jobs []Job, logger *slog.Logger) {
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(j.Every)
			defer ticker.Stop()
			for {
				runJob(ctx, j, logger)
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}
	wg.Wait()
}

func runJob(ctx context.Context, j Job, logger *slog.Logger) {
	defer func() {
		if r := recover(); r != nil {
			logger.ErrorContext(ctx, "job panicked", "job", j.Name, "panic", fmt.Sprint(r))
		}
	}()
	n, err := j.Run(ctx)
	if err != nil {
		// A run cut short by the shutdown is not a fault, and a run that failed
		// is never reported as a run that worked — whichever items it moved
		// first. What is reported is the error's classification, not its
		// message: errors from the domain name records, and logs are a PII-free
		// surface.
		if ctx.Err() == nil {
			logger.WarnContext(ctx, "job failed", "job", j.Name, "moved", n, "error_class", errorClass(err))
		}
		return
	}
	if n > 0 {
		logger.DebugContext(ctx, "job moved items", "job", j.Name, "moved", n)
	}
}

func errorClass(err error) string {
	if code, ok := fsm.CodeOf(err); ok {
		return string(code)
	}
	return "INTERNAL"
}
