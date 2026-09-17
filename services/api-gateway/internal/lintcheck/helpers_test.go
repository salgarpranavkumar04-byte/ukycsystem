package lintcheck_test

import (
	"context"
	"testing"
	"time"
)

// timeout bounds a command so a hung linter fails the test rather than the run.
func timeout(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), d)
}
