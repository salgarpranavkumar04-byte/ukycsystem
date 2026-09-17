package applier

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/audit"
)

// AuditEntry is an accountable event that is not a state change.
//
// Most audit records are written as a side effect of a transition. Some things
// must be accounted for precisely because nothing changed: a provider result
// that arrived after its check was finished and was thrown away, a denied
// decryption, a read of sensitive data (docs/phase-1/11-events-audit-data-model-cache.md
// §32.1). Those are recorded here, on the same per-tenant chain, with no domain
// event behind them.
type AuditEntry struct {
	TenantID   uuid.UUID
	AuditType  string
	Actor      Actor
	TargetType string
	TargetID   string
	// Outcome is SUCCESS, DENIED or FAILED.
	Outcome     audit.Outcome
	ReasonCodes []string
	RequestID   string
	// Payload is PII-free and covered by the keyed digest, not stored.
	Payload map[string]any
}

// Audit appends a record with no domain event behind it.
func (a *Applier) Audit(ctx context.Context, e AuditEntry) error {
	if err := e.validate(); err != nil {
		return err
	}
	_, err := inTx(ctx, a, func(tx pgx.Tx) (Result[string], error) {
		_, _, err := writeAuditEntry(ctx, a, tx, e)
		return Result[string]{}, err
	})
	return err
}

// AuditIn appends a record inside a unit, deferred like every other audit
// record in the unit so the lock order holds.
func AuditIn(ctx context.Context, u *Unit, e AuditEntry) error {
	if err := e.validate(); err != nil {
		return err
	}
	in, err := entryInput(ctx, e)
	if err != nil {
		return err
	}
	_, _, err = u.audit.write(ctx, u.a, u.tx, in)
	return err
}

func writeAuditEntry(ctx context.Context, a *Applier, tx pgx.Tx, e AuditEntry) (uuid.UUID, int64, error) {
	in, err := entryInput(ctx, e)
	if err != nil {
		return uuid.Nil, 0, err
	}
	return writeAudit(ctx, a, tx, in)
}

func entryInput(_ context.Context, e AuditEntry) (auditInput, error) {
	payload := e.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	in := auditInput{
		tenantID:   e.TenantID,
		auditType:  e.AuditType,
		targetType: e.TargetType,
		targetID:   e.TargetID,
		outcome:    e.Outcome,
		command: Command{
			Actor:       e.Actor,
			RequestID:   e.RequestID,
			ReasonCodes: e.ReasonCodes,
		},
		payload: payload,
	}
	return in, nil
}

func (e AuditEntry) validate() error {
	if e.TenantID == uuid.Nil {
		return errors.New("applier: an audit entry needs a tenant")
	}
	if strings.TrimSpace(e.AuditType) == "" {
		return errors.New("applier: an audit entry needs a type")
	}
	if strings.TrimSpace(e.Actor.ID) == "" || e.Actor.Kind == "" {
		return errors.New("applier: an audit entry needs an actor")
	}
	if !e.Outcome.Valid() {
		return errors.New("applier: an audit entry needs an outcome of SUCCESS, DENIED or FAILED")
	}
	return nil
}
