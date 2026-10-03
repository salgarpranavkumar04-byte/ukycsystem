package custody

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/kernel/audit"
)

// DB is the read side of the audit chain.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ReadQuota bounds how many customers one reviewer may look at in a window
// (TH-21).
//
// # It counts customers, not reads
//
// A reviewer who opens the same file ten times while working one case is doing
// their job. A reviewer who opens ten files has done something categorically
// different, and that is what this exists to stop. Counting reads would hold up
// the first and barely inconvenience the second, which is the wrong way round.
//
// # It counts from the audit chain
//
// Not from a cache. The audit record is written for every unwrap already, so
// there is no second source of truth to drift from this one — and a quota that
// resets when a cache restarts is a quota an attacker can reset by restarting a
// cache. The cost is a count per read, against an index that already exists.
//
// # What it is not
//
// It is a ceiling, not anomaly detection. It stops the reviewer who works
// steadily through a customer base; it does not notice the one who reads
// unusual files in usual numbers. That is the other half of TH-21 and is not
// built here.
type ReadQuota struct {
	db     DB
	per    int
	window time.Duration
}

// NewReadQuota allows a principal to read at most `per` distinct customers in
// `window`.
func NewReadQuota(db DB, per int, window time.Duration) (*ReadQuota, error) {
	switch {
	case db == nil:
		return nil, fmt.Errorf("custody: a read quota needs the audit chain to count from")
	case per <= 0:
		return nil, fmt.Errorf("custody: a read quota of %d would stop every read", per)
	case window <= 0:
		return nil, fmt.Errorf("custody: a read quota needs a window")
	}
	return &ReadQuota{db: db, per: per, window: window}, nil
}

// Allow implements keyprovider.ReadQuota.
//
// The customer already being read again is always allowed: a reviewer part-way
// through a case must not be cut off mid-file because the ceiling happened to
// be reached between two claims of the same customer.
func (q *ReadQuota) Allow(ctx context.Context, tenantID, principal string, use keyprovider.PurposeOfUse) (bool, error) {
	var distinct int
	err := q.db.QueryRow(ctx, `
		SELECT count(DISTINCT target_id) FROM audit_records
		 WHERE tenant_id = $1 AND audit_type = $2 AND occurred_at > $3
		   AND actor_id = $4 AND outcome = $5 AND reason_codes && $6`,
		tenantID, AuditDEKUnwrapped, time.Now().Add(-q.window), principal,
		audit.OutcomeSuccess, []string{UseReasonPrefix + string(use)}).Scan(&distinct)
	if err != nil {
		return false, fmt.Errorf("custody: count a reviewer's reads: %w", err)
	}
	return distinct < q.per, nil
}
