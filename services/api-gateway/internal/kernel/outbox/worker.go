package outbox

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DB is the part of a pgx pool a worker needs.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Handler performs the work a message describes.
//
// It runs outside any transaction: provider calls, signing calls and other I/O
// belong here, never inside the transaction that produced the message
// (docs/phase-1/10-state-machines.md §30.0 rule 7). A handler that needs to
// change state does so by calling the applier, which opens its own transaction.
type Handler func(ctx context.Context, m Message) error

// Config tunes a worker. Zero values are replaced by the defaults below.
type Config struct {
	// Name identifies this consumer. It is the key of the progress table, so
	// two deployments of the same logical consumer must share a name, and two
	// different consumers must not.
	Name string

	// Batch is how many messages one poll claims.
	Batch int

	// Lease is how long a claim holds a message before another worker may take
	// it. Longer than the slowest handler, or work is duplicated routinely
	// rather than only after a crash.
	Lease time.Duration

	// MaxAttempts is the claim count after which a message is dead-lettered.
	MaxAttempts int

	// MaxBackoff caps the exponential retry delay.
	MaxBackoff time.Duration

	// Poll is how long to wait after finding nothing to do.
	Poll time.Duration

	// Tenants restricts the worker to these tenants' messages. Empty means
	// every tenant, which is what a deployment runs.
	//
	// It exists so that background work can run against a database another
	// worker is also using — a test with the real relay running, or one
	// instance taking over a tenant during an incident — without claiming
	// messages that instance would then own and mark delivered.
	Tenants []uuid.UUID

	Logger *slog.Logger
}

// Defaults from §31.3: exponential backoff capped at an hour, dead-letter at 20
// attempts.
const (
	defaultBatch       = 20
	defaultLease       = 60 * time.Second
	defaultMaxAttempts = 20
	defaultMaxBackoff  = time.Hour
	defaultPoll        = time.Second
)

func (c *Config) applyDefaults() {
	if c.Batch <= 0 {
		c.Batch = defaultBatch
	}
	if c.Lease <= 0 {
		c.Lease = defaultLease
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = defaultMaxAttempts
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = defaultMaxBackoff
	}
	if c.Poll <= 0 {
		c.Poll = defaultPoll
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Worker claims and dispatches messages for the topics it handles.
type Worker struct {
	db       DB
	cfg      Config
	handlers map[string]Handler
	topics   []string
}

// NewWorker builds a worker. Handlers are keyed by topic; a worker claims only
// the topics it can handle, so an unrouted message waits for the worker that
// owns it instead of burning its attempts here.
func NewWorker(db DB, cfg Config, handlers map[string]Handler) (*Worker, error) {
	if db == nil {
		return nil, errors.New("outbox: database is required")
	}
	if cfg.Name == "" {
		return nil, errors.New("outbox: worker needs a name; it is the consumer key")
	}
	if len(handlers) == 0 {
		return nil, errors.New("outbox: worker needs at least one handler")
	}
	cfg.applyDefaults()

	topics := make([]string, 0, len(handlers))
	for topic, h := range handlers {
		if h == nil {
			return nil, fmt.Errorf("outbox: handler for topic %q is nil", topic)
		}
		topics = append(topics, topic)
	}

	return &Worker{db: db, cfg: cfg, handlers: handlers, topics: topics}, nil
}

// Run polls until the context is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}

		n, err := w.RunOnce(ctx)
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return err
		case err != nil:
			// A failing poll is an infrastructure problem, not a poison
			// message: log and back off rather than spinning.
			w.cfg.Logger.ErrorContext(ctx, "outbox poll failed",
				"worker", w.cfg.Name, "error", err)
			timer.Reset(w.cfg.Poll)
			continue
		}

		if n == 0 {
			timer.Reset(w.cfg.Poll)
			continue
		}
		// A full batch probably means more is waiting.
		timer.Reset(0)
	}
}

// RunOnce claims one batch and dispatches it, returning how many it handled.
func (w *Worker) RunOnce(ctx context.Context) (int, error) {
	messages, err := w.claim(ctx)
	if err != nil {
		return 0, err
	}

	for _, m := range messages {
		if err := w.dispatch(ctx, m); err != nil {
			return 0, err
		}
	}
	return len(messages), nil
}

// claim leases a batch of due messages.
//
// FOR UPDATE SKIP LOCKED is what lets several workers share one queue: a row
// another worker is claiming is passed over rather than waited on, so workers
// never serialise behind each other and never claim the same row.
func (w *Worker) claim(ctx context.Context) ([]Message, error) {
	const claim = `
		UPDATE outbox SET
			attempts     = attempts + 1,
			locked_until = now() + make_interval(secs => $1),
			locked_by    = $2
		WHERE outbox_id IN (
			SELECT outbox_id FROM outbox
			 WHERE published_at IS NULL
			   AND dead_lettered_at IS NULL
			   AND available_at <= now()
			   AND (locked_until IS NULL OR locked_until <= now())
			   AND topic = ANY($3)
			   AND ($5::uuid[] IS NULL OR tenant_id = ANY($5))
			 ORDER BY outbox_id
			 FOR UPDATE SKIP LOCKED
			 LIMIT $4
		)
		RETURNING outbox_id, event_id, tenant_id, topic, attempts`

	tx, err := w.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("outbox: begin claim: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var tenants []uuid.UUID
	if len(w.cfg.Tenants) > 0 {
		tenants = w.cfg.Tenants
	}
	rows, err := tx.Query(ctx, claim, seconds(w.cfg.Lease), w.cfg.Name, w.topics, w.cfg.Batch, tenants)
	if err != nil {
		return nil, fmt.Errorf("outbox: claim: %w", err)
	}

	var messages []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.EventID, &m.TenantID, &m.Topic, &m.Attempts); err != nil {
			rows.Close()
			return nil, fmt.Errorf("outbox: scan claimed message: %w", err)
		}
		messages = append(messages, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("outbox: read claimed messages: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("outbox: commit claim: %w", err)
	}

	// The subquery picks the oldest rows, but RETURNING has no defined order, so
	// the batch is sorted here. That makes a single worker strict FIFO within a
	// topic. Across workers there is no ordering guarantee and none is implied:
	// handlers must not depend on seeing messages in order.
	slices.SortFunc(messages, func(a, b Message) int { return cmp.Compare(a.ID, b.ID) })
	return messages, nil
}

// dispatch runs a handler and records the outcome.
func (w *Worker) dispatch(ctx context.Context, m Message) error {
	done, err := w.alreadyProcessed(ctx, m)
	if err != nil {
		return err
	}
	if done {
		// A redelivery of work this consumer has already finished.
		return w.succeed(ctx, m, false)
	}

	handler := w.handlers[m.Topic]
	handlerErr := runHandler(ctx, handler, m)
	if handlerErr == nil {
		return w.succeed(ctx, m, true)
	}

	// A cancelled context is the process shutting down, not the message
	// failing. Leave the lease to expire so another worker picks it up.
	if ctx.Err() != nil {
		return ctx.Err()
	}

	w.cfg.Logger.WarnContext(ctx, "outbox handler failed",
		"worker", w.cfg.Name, "topic", m.Topic, "outbox_id", m.ID,
		"attempts", m.Attempts, "error", handlerErr)

	if m.Attempts >= w.cfg.MaxAttempts {
		return w.deadLetter(ctx, m, handlerErr)
	}
	return w.retryLater(ctx, m, handlerErr)
}

// runHandler contains a panicking handler: one bad message must not take the
// worker down and stall every other topic it serves.
func runHandler(ctx context.Context, h Handler, m Message) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("outbox: handler panicked: %v", r)
		}
	}()
	return h(ctx, m)
}

func (w *Worker) alreadyProcessed(ctx context.Context, m Message) (bool, error) {
	const q = `
		SELECT EXISTS (
			SELECT 1 FROM outbox_consumer_progress
			 WHERE consumer = $1 AND event_id = $2 AND topic = $3)`

	var exists bool
	if err := w.db.QueryRow(ctx, q, w.cfg.Name, m.EventID, m.Topic).Scan(&exists); err != nil {
		return false, fmt.Errorf("outbox: read consumer progress: %w", err)
	}
	return exists, nil
}

// succeed marks the message published and, when the handler actually ran,
// records the consumer's progress in the same transaction.
func (w *Worker) succeed(ctx context.Context, m Message, recordProgress bool) error {
	tx, err := w.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("outbox: begin publish: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if recordProgress {
		const progress = `
			INSERT INTO outbox_consumer_progress (consumer, event_id, tenant_id, topic)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT DO NOTHING`
		if _, err := tx.Exec(ctx, progress, w.cfg.Name, m.EventID, m.TenantID, m.Topic); err != nil {
			return fmt.Errorf("outbox: record consumer progress: %w", err)
		}
	}

	const publish = `
		UPDATE outbox SET published_at = now(), locked_until = NULL, locked_by = NULL, last_error = NULL
		 WHERE outbox_id = $1`
	if _, err := tx.Exec(ctx, publish, m.ID); err != nil {
		return fmt.Errorf("outbox: mark published: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("outbox: commit publish: %w", err)
	}
	return nil
}

// retryLater schedules the next attempt with exponential backoff.
func (w *Worker) retryLater(ctx context.Context, m Message, cause error) error {
	const retry = `
		UPDATE outbox SET
			available_at = now() + make_interval(secs => $2),
			locked_until = NULL,
			locked_by    = NULL,
			last_error   = $3
		 WHERE outbox_id = $1`

	if _, err := w.db.Exec(ctx, retry, m.ID, seconds(w.backoff(m.Attempts)), truncateError(cause)); err != nil {
		return fmt.Errorf("outbox: schedule retry: %w", err)
	}
	return nil
}

// seconds renders a duration for make_interval. Go's duration strings are not
// PostgreSQL intervals — "1ns" is not a value PostgreSQL will parse — so the
// value crosses as a number, not as text.
func seconds(d time.Duration) float64 { return d.Seconds() }

// backoff is 2^attempts seconds, capped. Attempts is at least 1 here, so the
// first retry waits two seconds rather than one.
func (w *Worker) backoff(attempts int) time.Duration {
	if attempts > 62 { // 2^63 seconds overflows; the cap applies long before
		return w.cfg.MaxBackoff
	}
	d := time.Duration(math.Pow(2, float64(attempts))) * time.Second
	if d <= 0 || d > w.cfg.MaxBackoff {
		return w.cfg.MaxBackoff
	}
	return d
}

// deadLetter parks a message that has exhausted its attempts.
func (w *Worker) deadLetter(ctx context.Context, m Message, cause error) error {
	tx, err := w.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("outbox: begin dead-letter: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const record = `
		INSERT INTO outbox_dead_letters (outbox_id, event_id, tenant_id, topic, attempts, last_error)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (outbox_id) DO NOTHING`
	if _, err := tx.Exec(ctx, record, m.ID, m.EventID, m.TenantID, m.Topic, m.Attempts, truncateError(cause)); err != nil {
		return fmt.Errorf("outbox: record dead letter: %w", err)
	}

	const park = `
		UPDATE outbox SET dead_lettered_at = now(), locked_until = NULL, locked_by = NULL, last_error = $2
		 WHERE outbox_id = $1`
	if _, err := tx.Exec(ctx, park, m.ID, truncateError(cause)); err != nil {
		return fmt.Errorf("outbox: park dead letter: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("outbox: commit dead-letter: %w", err)
	}

	// Alerting proper is Phase 2 (§31.3). Until then this log line is the
	// signal: a dead letter is always an operator problem, never routine.
	w.cfg.Logger.ErrorContext(ctx, "outbox message dead-lettered",
		"worker", w.cfg.Name, "topic", m.Topic, "outbox_id", m.ID,
		"tenant_id", m.TenantID, "attempts", m.Attempts, "error", cause)
	return nil
}

// truncateError keeps last_error bounded. Handler errors are developer-facing
// strings; they must not become an unbounded column, and PII has no business
// in one either (§31.2).
func truncateError(err error) string {
	const max = 500
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// DeadLetters reads parked messages for a tenant, newest first. Operator tooling
// in Phase 2 replaces this; it exists now so the dead-letter path is observable.
func DeadLetters(ctx context.Context, db DB, tenantID uuid.UUID, limit int) ([]Message, error) {
	const q = `
		SELECT outbox_id, event_id, tenant_id, topic, attempts
		  FROM outbox_dead_letters
		 WHERE tenant_id = $1
		 ORDER BY dead_lettered_at DESC, outbox_id DESC
		 LIMIT $2`

	rows, err := db.Query(ctx, q, tenantID, limit)
	if err != nil {
		return nil, fmt.Errorf("outbox: read dead letters: %w", err)
	}
	defer rows.Close()

	var out []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.EventID, &m.TenantID, &m.Topic, &m.Attempts); err != nil {
			return nil, fmt.Errorf("outbox: scan dead letter: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
