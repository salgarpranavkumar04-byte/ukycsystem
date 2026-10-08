package credential_test

import (
	"context"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/testenv"
)

// The judgement is tested on its own; this runs the query that feeds it, so a
// change to the schema or the statement is caught rather than discovered by the
// job failing quietly at three in the morning.
func TestTheRevocationQueryRuns(t *testing.T) {
	s := testenv.New(t)
	w, err := credential.NewRevocationWatch(s.App, s.Pool, time.Hour, 10, 3, nil)
	if err != nil {
		t.Fatalf("NewRevocationWatch: %v", err)
	}
	n, err := w.Check(context.Background(), nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if n != 0 {
		t.Fatalf("%d spikes recorded in a database with no revocations in it", n)
	}
}
