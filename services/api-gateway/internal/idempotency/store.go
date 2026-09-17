// Package idempotency makes mutating HTTP requests safely retryable.
//
// A client that times out cannot tell whether its request was applied. Without
// a record of what was already done, its retry either duplicates the mutation
// or the client gives up on work that in fact succeeded. The record here turns
// the retry into a replay of the original answer
// (docs/phase-1/12-api-contract.md §34.1, story P1.1/S11).
//
// It lives in PostgreSQL, never in Valkey. A cache miss on an idempotency
// record would silently re-execute a mutation, which is the failure the record
// exists to prevent (§35.1).
//
// This is distinct from the kernel's command idempotency. That one stops a
// replayed command producing a second state change; this one stops a replayed
// *request* producing a second anything, including for requests that never
// reach an aggregate.
package idempotency

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DB is the part of a pgx pool the store needs.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Retention is how long a record answers replays. After it, the same key
// executes afresh.
const Retention = 24 * time.Hour

// Errors callers distinguish.
var (
	// ErrKeyReused means the key was first used with a different request body.
	// That is a client bug, not a retry: serving the first request's answer
	// would tell the client something happened that did not.
	ErrKeyReused = errors.New("idempotency: key was first used with a different request")

	// ErrInProgress means an identical request is still running. The caller
	// should retry; it is the one retryable idempotency outcome.
	ErrInProgress = errors.New("idempotency: an identical request is in progress")
)

// Key identifies a record. Scoped to (tenant, principal, route) per §34.1: one
// tenant's key must never collide with another's, and reusing a key on a
// different route is a different request.
type Key struct {
	TenantID    uuid.UUID
	PrincipalID uuid.UUID
	Route       string
	Value       string
}

// Response is what a completed request replied.
type Response struct {
	Status int
	Body   []byte
}

// Store reads and writes idempotency records.
type Store struct {
	db        DB
	retention time.Duration
}

// New builds a Store.
func New(db DB, retention time.Duration) (*Store, error) {
	if db == nil {
		return nil, errors.New("idempotency: database is required")
	}
	if retention <= 0 {
		retention = Retention
	}
	return &Store{db: db, retention: retention}, nil
}

// RequestHash digests the request a key was used with.
//
// Method and route are included as well as the body: an empty-bodied DELETE and
// an empty-bodied POST on the same route would otherwise hash identically.
func RequestHash(method, route string, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte("ukyc/idempotency-request/v1"))
	writeField(h, []byte(method))
	writeField(h, []byte(route))
	writeField(h, body)
	return h.Sum(nil)
}

func writeField(h interface{ Write([]byte) (int, error) }, b []byte) {
	var n [8]byte
	for i := range 8 {
		n[7-i] = byte(len(b) >> (8 * i))
	}
	_, _ = h.Write(n[:])
	_, _ = h.Write(b)
}

// Begin claims a key for execution.
//
// It returns one of three outcomes:
//
//   - a replay: the key completed before, with this same request. The stored
//     response is returned and the caller must not execute.
//   - nil, nil: the key is newly claimed. The caller executes and must then
//     call Complete or Abandon.
//   - an error: ErrKeyReused, ErrInProgress, or a database failure.
func (s *Store) Begin(ctx context.Context, key Key, requestHash []byte) (*Response, error) {
	if err := key.validate(); err != nil {
		return nil, err
	}
	if len(requestHash) == 0 {
		return nil, errors.New("idempotency: request hash is required")
	}

	// One statement, so two concurrent first-attempts cannot both claim. The
	// insert wins or the select-back tells us who did.
	const claim = `
		INSERT INTO idempotency_keys (
			tenant_id, principal_id, route, idempotency_key, request_hash, state, expires_at
		) VALUES ($1, $2, $3, $4, $5, 'IN_PROGRESS', now() + make_interval(secs => $6))
		ON CONFLICT (tenant_id, principal_id, route, idempotency_key) DO UPDATE
			-- A no-op update, taken only to lock the existing row and return it.
			SET route = idempotency_keys.route
		RETURNING request_hash, state, response_status, response_body,
		          (xmax = 0) AS inserted`

	var (
		storedHash []byte
		state      string
		status     *int
		body       []byte
		inserted   bool
	)
	err := s.db.QueryRow(ctx, claim,
		key.TenantID, key.PrincipalID, key.Route, key.Value, requestHash, s.retention.Seconds()).
		Scan(&storedHash, &state, &status, &body, &inserted)
	if err != nil {
		return nil, fmt.Errorf("idempotency: claim key: %w", err)
	}

	if inserted {
		return nil, nil
	}

	// An existing record. Compare the request before anything else: a key used
	// with a different body is a bug whatever state the record is in.
	if !equalHash(storedHash, requestHash) {
		return nil, ErrKeyReused
	}

	if state == "IN_PROGRESS" {
		return nil, ErrInProgress
	}
	if status == nil {
		// The completed-has-response constraint makes this unreachable; treat
		// it as a failure rather than replaying an empty answer.
		return nil, errors.New("idempotency: completed record has no response")
	}
	return &Response{Status: *status, Body: body}, nil
}

// Complete records the response a claimed key produced.
func (s *Store) Complete(ctx context.Context, key Key, resp Response) error {
	const q = `
		UPDATE idempotency_keys
		   SET state = 'COMPLETED', response_status = $5, response_body = $6, completed_at = now()
		 WHERE tenant_id = $1 AND principal_id = $2 AND route = $3 AND idempotency_key = $4
		   AND state = 'IN_PROGRESS'`

	tag, err := s.db.Exec(ctx, q, key.TenantID, key.PrincipalID, key.Route, key.Value, resp.Status, resp.Body)
	if err != nil {
		return fmt.Errorf("idempotency: complete key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errors.New("idempotency: no in-progress record to complete")
	}
	return nil
}

// Abandon releases a claim whose request never produced a response — the
// handler panicked, or the process is shutting down. Without it the key would
// answer ErrInProgress until it expired, locking the client out of retrying
// work that never happened.
func (s *Store) Abandon(ctx context.Context, key Key) error {
	const q = `
		DELETE FROM idempotency_keys
		 WHERE tenant_id = $1 AND principal_id = $2 AND route = $3 AND idempotency_key = $4
		   AND state = 'IN_PROGRESS'`

	if _, err := s.db.Exec(ctx, q, key.TenantID, key.PrincipalID, key.Route, key.Value); err != nil {
		return fmt.Errorf("idempotency: abandon key: %w", err)
	}
	return nil
}

// Sweep removes expired records and returns how many it removed. A record past
// its retention answers nothing, so keeping it only grows the table.
func (s *Store) Sweep(ctx context.Context, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	const q = `
		DELETE FROM idempotency_keys
		 WHERE ctid IN (
			SELECT ctid FROM idempotency_keys WHERE expires_at <= now() LIMIT $1)`

	tag, err := s.db.Exec(ctx, q, limit)
	if err != nil {
		return 0, fmt.Errorf("idempotency: sweep: %w", err)
	}
	return tag.RowsAffected(), nil
}

func (k Key) validate() error {
	if k.TenantID == uuid.Nil || k.PrincipalID == uuid.Nil {
		return errors.New("idempotency: key must be scoped to a tenant and principal")
	}
	if k.Route == "" {
		return errors.New("idempotency: key must be scoped to a route")
	}
	if k.Value == "" {
		return errors.New("idempotency: key value is required")
	}
	if len(k.Value) > 255 {
		return errors.New("idempotency: key value is longer than 255 characters")
	}
	return nil
}

func equalHash(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
