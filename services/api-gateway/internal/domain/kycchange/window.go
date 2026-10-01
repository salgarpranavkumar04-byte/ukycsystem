package kycchange

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The acknowledgement window closing on its own (§E's last row, §F's expiry).
//
// A relier that says nothing is not a relier that agreed. When the window
// closes, each unanswered notification is EXPIRED and the propagation times
// out — and both are reported, because an institution relying on a credential
// it has been told about and not acted on is exactly what an operator and a
// supervisor need to see.
//
// EXPIRED is not the end of the record: a late acknowledgement is still
// accepted, and it still moves what the dependent stands on.

// CloseWindows expires the notifications whose window has closed and times out
// their propagations. tenants, when given, restricts it to those reliers'.
func (p *Propagations) CloseWindows(ctx context.Context, tenants []uuid.UUID, limit int) (int, error) {
	if limit <= 0 {
		limit = 100
	}
	var filter any
	if len(tenants) > 0 {
		filter = tenants
	}
	rows, err := p.db.Query(ctx, `
		SELECT notification_id, propagation_id FROM change_notifications
		 WHERE state IN ('DISPATCHED', 'DELIVERED') AND ack_due_at IS NOT NULL AND ack_due_at <= now()
		   AND ($1::uuid[] IS NULL OR relier_tenant_id = ANY($1::uuid[]))
		 ORDER BY ack_due_at
		 LIMIT $2`, filter, limit)
	if err != nil {
		return 0, fmt.Errorf("kycchange: find the notices whose window has closed: %w", err)
	}
	type due struct{ notification, propagation uuid.UUID }
	var closing []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.notification, &d.propagation); err != nil {
			rows.Close()
			return 0, err
		}
		closing = append(closing, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	propagations := map[uuid.UUID]bool{}
	for _, d := range closing {
		if err := p.expire(ctx, d.notification); err != nil {
			return 0, err
		}
		propagations[d.propagation] = true
	}
	for propagation := range propagations {
		if err := p.timeOut(ctx, propagation); err != nil {
			return 0, err
		}
	}
	return len(closing), nil
}

// expire closes one notification's window. What the relier was told, and that
// it did not answer, stays on the record.
func (p *Propagations) expire(ctx context.Context, notificationID uuid.UUID) error {
	return p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, NotificationLockRef(p.platform, notificationID)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[NotificationState]{
			Machine: NotificationMachine, Table: "change_notifications", IDColumn: "notification_id",
			ID: notificationID, TenantID: p.platform,
			Command: applier.Command{Trigger: TriggerExpireNotification, Actor: p.sweeper(),
				CommandID: "expire:" + notificationID.String(), ReasonCodes: []string{ReasonAckWindowClosed}},
		})
		if fsm.IsCode(err, fsm.CodeIllegalTransition) {
			// Answered or superseded between the query and the unit.
			return nil
		}
		return err
	})
}

// ReasonAckWindowClosed is a notice nobody answered in time.
const ReasonAckWindowClosed = "ACK_WINDOW_CLOSED"

// timeOut closes a propagation's window, once no dependent of it can still
// answer inside one. A propagation whose dependents all answered is completed
// by the acknowledgement that finished it, not here.
func (p *Propagations) timeOut(ctx context.Context, propagationID uuid.UUID) error {
	var waiting int
	if err := p.db.QueryRow(ctx, `
		SELECT count(*) FROM change_notifications
		 WHERE propagation_id = $1 AND state IN ('PENDING', 'RETRY_PENDING', 'DISPATCHED', 'DELIVERED')`,
		propagationID).Scan(&waiting); err != nil {
		return fmt.Errorf("kycchange: count the dependents still inside the window: %w", err)
	}
	if waiting > 0 {
		return nil
	}
	return p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, PropagationLockRef(p.platform, propagationID)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[PropagationState]{
			Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
			ID: propagationID, TenantID: p.platform,
			Command: applier.Command{Trigger: TriggerAckWindowClosed, Actor: p.sweeper(),
				CommandID:   "timed-out:" + propagationID.String(),
				ReasonCodes: []string{ReasonAckWindowClosed}},
		})
		if fsm.IsCode(err, fsm.CodeIllegalTransition) {
			return nil
		}
		return err
	})
}

func (p *Propagations) sweeper() applier.Actor {
	return applier.Actor{Kind: fsm.ActorService, ID: p.actorID}
}

// Stale is one dependent that was told and has not acted: what it was told,
// when it was due, and where it still stands. It is the report an operator
// reads and a supervisor asks for.
type Stale struct {
	NotificationID      uuid.UUID
	PropagationID       uuid.UUID
	LinkID              uuid.UUID
	RelierTenantID      uuid.UUID
	RelierInstitutionID uuid.UUID
	Class               string
	State               NotificationState
	ToLineageSeq        *int
	// AppliedLineageSeq is the position the dependent stands on, or zero if it
	// has applied nothing of this lineage.
	AppliedLineageSeq int
	AckDueAt          *time.Time
	CreatedAt         time.Time
}

// StaleDependents are the dependents that were told and have not answered: the
// expired, the failed, and those whose window has closed but which the sweeper
// has not reached yet. Only the platform runs it — it spans institutions, which
// is exactly why no institution may.
func (p *Propagations) StaleDependents(ctx context.Context, limit int) ([]Stale, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := p.db.Query(ctx, `
		SELECT n.notification_id, n.propagation_id, n.link_id, n.relier_tenant_id, n.relier_institution_id,
		       n.class, n.state, n.to_lineage_seq, coalesce(d.applied_lineage_seq, 0), n.ack_due_at, n.created_at
		  FROM change_notifications n
		  LEFT JOIN dependent_states d ON d.link_id = n.link_id
		 WHERE n.state IN ('EXPIRED', 'FAILED')
		    OR (n.state IN ('DISPATCHED', 'DELIVERED') AND n.ack_due_at IS NOT NULL AND n.ack_due_at <= now())
		 ORDER BY n.ack_due_at NULLS LAST, n.notification_id
		 LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("kycchange: read the stale dependents: %w", err)
	}
	defer rows.Close()
	var out []Stale
	for rows.Next() {
		var (
			s     Stale
			state string
		)
		if err := rows.Scan(&s.NotificationID, &s.PropagationID, &s.LinkID, &s.RelierTenantID,
			&s.RelierInstitutionID, &s.Class, &state, &s.ToLineageSeq, &s.AppliedLineageSeq, &s.AckDueAt,
			&s.CreatedAt); err != nil {
			return nil, fmt.Errorf("kycchange: read a stale dependent: %w", err)
		}
		s.State = NotificationState(state)
		out = append(out, s)
	}
	return out, rows.Err()
}
