// Package outbox queues asynchronous work in the transaction that caused it.
//
// Phase 1 runs no broker. A message is a row written beside the domain event
// (docs/phase-1/11-events-audit-data-model-cache.md §31.3), which is what makes
// the two impossible to disagree: a rolled-back transition leaves no message,
// and a committed one cannot lose its message to a crash before publication.
//
// Delivery is at-least-once. A handler can be called twice for one event — the
// worker leases a row, calls out, and only then records the result, so a crash
// between the call and the record replays it. Handlers are therefore required
// to be idempotent; the consumer-progress table makes the ordinary duplicate a
// no-op, and is not a substitute for a handler that can safely run twice.
package outbox

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Message is one unit of queued work.
type Message struct {
	ID       int64
	EventID  uuid.UUID
	TenantID uuid.UUID
	Topic    string
	// Attempts counts claims including this one, so the first delivery is 1.
	Attempts int
}

// Enqueue writes a message in the caller's transaction.
//
// Re-enqueueing the same (event, topic) is not an error: the applier may be
// replaying a command, and the work was already queued the first time.
func Enqueue(ctx context.Context, tx pgx.Tx, tenantID, eventID uuid.UUID, topic string) error {
	if strings.TrimSpace(topic) == "" {
		return errors.New("outbox: topic is required")
	}
	const insert = `
		INSERT INTO outbox (event_id, tenant_id, topic)
		VALUES ($1, $2, $3)
		ON CONFLICT ON CONSTRAINT outbox_event_topic_unique DO NOTHING`

	if _, err := tx.Exec(ctx, insert, eventID, tenantID, topic); err != nil {
		return fmt.Errorf("outbox: enqueue %s: %w", topic, err)
	}
	return nil
}

// Enqueuer adapts Enqueue to the interface the applier depends on, so the
// kernel's applier does not import this package.
type Enqueuer struct{}

// Enqueue implements the applier's outbox interface.
func (Enqueuer) Enqueue(ctx context.Context, tx pgx.Tx, tenantID, eventID uuid.UUID, topic string) error {
	return Enqueue(ctx, tx, tenantID, eventID, topic)
}
