package kycchange

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The relier's inbox (§F, §G.4).
//
// A notification is dispatched by being written where the relier reads it, and
// nothing is pushed: Phase 1B's channel is a pull, as notices are. The relier
// fetches its inbox in sequence order, and answers with an outcome and the
// lineage position it has applied.
//
// Sequence numbers decide everything. An acknowledgement that arrives after a
// newer one has already been applied is stale: it is recorded as
// SUPERSEDED_LOCALLY and moves nothing, because a dependent never goes
// backwards (§C.1 rule 2).

// Notice is one notification as its relier reads it. It names the relier's own
// link and the opaque lineage reference, never the issuer's lineage id, its
// block or its customer.
type Notice struct {
	NotificationID uuid.UUID
	LinkID         uuid.UUID
	Class          string
	// PropagationSeq orders a lineage's news, and LineageRef identifies the
	// lineage to this relier and to no other.
	PropagationSeq int
	LineageRef     []byte
	FromLineageSeq *int
	ToLineageSeq   *int
	// PredecessorStatus is what has become of the credential the relier holds.
	PredecessorStatus string
	// ChangedClaimsInScope are names, and only those this relier was shown.
	ChangedClaimsInScope []string
	SuccessorRetrievable bool
	State                NotificationState
	Outcome              string
	AckDueAt             *time.Time
	AcknowledgedAt       *time.Time
	CreatedAt            time.Time
}

// DefaultDispatchAttempts is how many times a notification is offered before it
// is recorded as failed and listed in the stale report.
const DefaultDispatchAttempts = 20

// Dispatch puts a propagation's notifications where their reliers read them,
// and opens the acknowledgement window. In Phase 1B that is one transaction per
// notification and no network call at all: the inbox is the relier's own view of
// the platform's record, so "dispatched" means written and readable.
//
// What the propagation does next is read from the notifications themselves
// (§E): while any is still waiting it stays open and the sweep tries again;
// once none is waiting it is dispatched if any reached a relier, and failed if
// none did.
func (p *Propagations) Dispatch(ctx context.Context, propagationID uuid.UUID) error {
	// Only a propagation waiting to be dispatched is dispatched. One that
	// reached no eligible dependent is already complete, and one already
	// tracking has had its window opened; calling this again on either is a
	// redelivery, not a dispatch.
	var state string
	if err := p.db.QueryRow(ctx, `SELECT state FROM change_propagations WHERE propagation_id = $1`,
		propagationID).Scan(&state); err != nil {
		return fmt.Errorf("kycchange: read the propagation to dispatch: %w", err)
	}
	if PropagationState(state) != PropagationNotifying {
		return nil
	}
	pending, err := p.pending(ctx, propagationID)
	if err != nil {
		return err
	}
	for _, n := range pending {
		if err := p.dispatchOne(ctx, n); err != nil {
			return err
		}
	}
	waiting, dispatched, err := p.counts(ctx, propagationID)
	if err != nil || waiting > 0 {
		return err
	}
	if dispatched == 0 {
		return p.failDispatch(ctx, propagationID)
	}
	return p.track(ctx, propagationID, dispatched)
}

// counts are how many of a propagation's notifications are still waiting to be
// dispatched, and how many reached their relier.
func (p *Propagations) counts(ctx context.Context, propagationID uuid.UUID) (waiting, dispatched int, err error) {
	err = p.db.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE state IN ('PENDING', 'RETRY_PENDING')),
		       count(*) FILTER (WHERE state NOT IN ('PENDING', 'RETRY_PENDING', 'FAILED'))
		  FROM change_notifications WHERE propagation_id = $1`, propagationID).Scan(&waiting, &dispatched)
	if err != nil {
		return 0, 0, fmt.Errorf("kycchange: count the propagation's notifications: %w", err)
	}
	return waiting, dispatched, nil
}

// track opens the acknowledgement window, which starts when the news is
// readable rather than when it was made: a relier has its whole window however
// long the dispatch took.
func (p *Propagations) track(ctx context.Context, propagationID uuid.UUID, dispatched int) error {
	return p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, PropagationLockRef(p.platform, propagationID)); err != nil {
			return err
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[PropagationState]{
			Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
			ID: propagationID, TenantID: p.platform,
			Command: applier.Command{Trigger: TriggerDispatched, Actor: p.service(),
				CommandID: "dispatched:" + propagationID.String(),
				Payload:   map[string]any{"dispatched": dispatched}},
		}); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[PropagationState]{
			Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
			ID: propagationID, TenantID: p.platform,
			Columns: map[string]any{"ack_due_at": time.Now().Add(p.ackIn)},
			Command: applier.Command{Trigger: TriggerTrack, Actor: p.service(),
				CommandID: "track:" + propagationID.String(),
				Payload:   map[string]any{"ack_window_seconds": int(p.ackIn.Seconds())}},
			Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[PropagationState]) error {
				// Each notification carries the same due date, so a relier
				// reading its inbox sees when it must answer without reading
				// the platform's own record.
				_, err := tx.Exec(ctx, `
					UPDATE change_notifications SET ack_due_at = (
					        SELECT ack_due_at FROM change_propagations WHERE propagation_id = $1)
					 WHERE propagation_id = $1 AND state IN ('DISPATCHED', 'DELIVERED')`, propagationID)
				return err
			},
		})
		return err
	})
}

// failDispatch is the end where nothing could be delivered to anyone: an
// operator's problem, and the dependents are listed as stale.
func (p *Propagations) failDispatch(ctx context.Context, propagationID uuid.UUID) error {
	return p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, PropagationLockRef(p.platform, propagationID)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[PropagationState]{
			Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
			ID: propagationID, TenantID: p.platform,
			Command: applier.Command{Trigger: TriggerDispatchFailed, Actor: p.service(),
				CommandID:   "dispatch-failed:" + propagationID.String(),
				ReasonCodes: []string{ReasonDispatchExhausted}},
		})
		return err
	})
}

// ReasonDispatchExhausted is a notification nobody could be given.
const ReasonDispatchExhausted = "DISPATCH_EXHAUSTED"

// DispatchDue dispatches the notifications of every propagation waiting to be
// dispatched. tenants, when given, restricts it to those reliers' news.
func (p *Propagations) DispatchDue(ctx context.Context, tenants []uuid.UUID, limit int) (int, error) {
	if limit <= 0 {
		limit = 100
	}
	var filter any
	if len(tenants) > 0 {
		filter = tenants
	}
	rows, err := p.db.Query(ctx, `
		SELECT DISTINCT g.propagation_id FROM change_propagations g
		  JOIN change_notifications n ON n.propagation_id = g.propagation_id
		 WHERE g.state = 'NOTIFICATION_PENDING' AND n.state IN ('PENDING', 'RETRY_PENDING')
		   AND n.available_at <= now()
		   AND ($1::uuid[] IS NULL OR n.relier_tenant_id = ANY($1::uuid[]))
		 ORDER BY g.propagation_id
		 LIMIT $2`, filter, limit)
	if err != nil {
		return 0, fmt.Errorf("kycchange: find the propagations to dispatch: %w", err)
	}
	var due []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		due = append(due, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, id := range due {
		if err := p.Dispatch(ctx, id); err != nil {
			return 0, err
		}
	}
	return len(due), nil
}

// waiting is one notification still to be dispatched, and the relier it is for.
type waiting struct {
	id       uuid.UUID
	relier   uuid.UUID
	attempts int
}

func (p *Propagations) pending(ctx context.Context, propagationID uuid.UUID) ([]waiting, error) {
	rows, err := p.db.Query(ctx, `
		SELECT notification_id, relier_tenant_id, attempts FROM change_notifications
		 WHERE propagation_id = $1 AND state IN ('PENDING', 'RETRY_PENDING') AND available_at <= now()
		 ORDER BY notification_id`, propagationID)
	if err != nil {
		return nil, fmt.Errorf("kycchange: list the notifications to dispatch: %w", err)
	}
	defer rows.Close()
	var out []waiting
	for rows.Next() {
		var w waiting
		if err := rows.Scan(&w.id, &w.relier, &w.attempts); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// dispatchOne moves one notification into its relier's inbox. A relier whose
// tenant has ended is never dispatched to: the news has nowhere to go, so the
// attempt is counted and tried again later, and once the attempts are spent the
// record says it failed rather than retrying for ever.
//
// A further failed attempt on a notification that is already retrying is **not
// a transition**: it raises the attempt count and pushes the backoff, and is
// accounted for as an audit record of its own (§F's self-loop, as batch 1
// recorded it).
func (p *Propagations) dispatchOne(ctx context.Context, w waiting) error {
	var status string
	if err := p.db.QueryRow(ctx, `SELECT status FROM tenants WHERE tenant_id = $1`, w.relier).Scan(&status); err != nil {
		return fmt.Errorf("kycchange: read the relier's tenant: %w", err)
	}
	if status == "ACTIVE" {
		return p.moveNotification(ctx, w, TriggerDispatch, "", nil)
	}
	columns := map[string]any{"attempts": w.attempts + 1,
		"available_at": time.Now().Add(backoff(w.attempts + 1))}
	switch {
	case w.attempts+1 >= p.attempts:
		return p.moveNotification(ctx, w, TriggerDispatchExhausted, ReasonRelierNotActive, columns)
	case w.attempts == 0:
		return p.moveNotification(ctx, w, TriggerRetryDispatch, ReasonRelierNotActive, columns)
	}
	// Already retrying: the counter and the backoff move, and nothing else.
	return p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, NotificationLockRef(p.platform, w.id)); err != nil {
			return err
		}
		if _, err := u.Tx().Exec(ctx, `
			UPDATE change_notifications SET attempts = $2, available_at = $3
			 WHERE notification_id = $1 AND state = 'RETRY_PENDING'`,
			w.id, columns["attempts"], columns["available_at"]); err != nil {
			return fmt.Errorf("kycchange: record a further dispatch attempt: %w", err)
		}
		return applier.AuditIn(ctx, u, applier.AuditEntry{
			TenantID: p.platform, AuditType: "CHANGE_NOTIFICATION_RETRY", Actor: p.service(),
			TargetType: "change_notification", TargetID: w.id.String(), Outcome: audit.OutcomeFailed,
			ReasonCodes: []string{ReasonRelierNotActive},
			Payload:     map[string]any{"attempts": w.attempts + 1},
		})
	})
}

// moveNotification applies one transition of a notification as the platform.
func (p *Propagations) moveNotification(ctx context.Context, w waiting, trigger fsm.Trigger, reason string,
	columns map[string]any) error {
	return p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, NotificationLockRef(p.platform, w.id)); err != nil {
			return err
		}
		var codes []string
		if reason != "" {
			codes = []string{reason}
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[NotificationState]{
			Machine: NotificationMachine, Table: "change_notifications", IDColumn: "notification_id",
			ID: w.id, TenantID: p.platform, Columns: columns,
			Command: applier.Command{Trigger: trigger, Actor: p.service(),
				CommandID: fmt.Sprintf("dispatch:%s:%d", w.id, w.attempts), ReasonCodes: codes},
		})
		return err
	})
}

// backoff is 2^attempts seconds, capped at an hour (§F).
func backoff(attempts int) time.Duration {
	d := time.Duration(1<<min(attempts, 12)) * time.Second
	return min(d, time.Hour)
}

// NotificationLockRef locks one notification.
func NotificationLockRef(tenantID, notificationID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: NotificationMachine.Name(), ID: notificationID},
		Table: "change_notifications", IDColumn: "notification_id",
	}
}

// List is the relier's inbox, in the order the news happened: by the lineage's
// propagation sequence, which is the only order there is. unanswered restricts
// it to what the relier has still to act on.
func (p *Propagations) List(ctx context.Context, relierTenantID uuid.UUID, unanswered bool) ([]Notice, error) {
	rows, err := p.db.Query(ctx, `
		SELECT n.notification_id, n.link_id, n.class, g.propagation_seq, l.issuer_lineage_ref,
		       n.from_lineage_seq, n.to_lineage_seq, n.predecessor_status, n.changed_claims_in_scope,
		       n.successor_retrievable, n.state, coalesce(n.outcome, ''), n.ack_due_at, n.acknowledged_at,
		       n.created_at
		  FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		  JOIN reliance_links l ON l.link_id = n.link_id
		 WHERE n.relier_tenant_id = $1
		   AND n.state <> 'PENDING' AND n.state <> 'RETRY_PENDING'
		   AND ($2 = false OR n.state NOT IN ('ACKNOWLEDGED', 'SUPERSEDED', 'FAILED'))
		 ORDER BY g.propagation_seq, n.created_at, n.notification_id`, relierTenantID, unanswered)
	if err != nil {
		return nil, fmt.Errorf("kycchange: read the relier's inbox: %w", err)
	}
	defer rows.Close()
	var out []Notice
	for rows.Next() {
		n, err := scanNotice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func scanNotice(rows pgx.Rows) (Notice, error) {
	var (
		n     Notice
		state string
	)
	if err := rows.Scan(&n.NotificationID, &n.LinkID, &n.Class, &n.PropagationSeq, &n.LineageRef,
		&n.FromLineageSeq, &n.ToLineageSeq, &n.PredecessorStatus, &n.ChangedClaimsInScope,
		&n.SuccessorRetrievable, &state, &n.Outcome, &n.AckDueAt, &n.AcknowledgedAt, &n.CreatedAt); err != nil {
		return Notice{}, fmt.Errorf("kycchange: read a notice: %w", err)
	}
	n.State = NotificationState(state)
	return n, nil
}

// Fetch is one notice of the relier's own, and the first fetch records that it
// was delivered. Another relier's notification reads as absent, as every
// tenant-owned record does.
func (p *Propagations) Fetch(ctx context.Context, relierTenantID, notificationID uuid.UUID,
	principal, commandID string) (Notice, error) {
	n, err := p.notice(ctx, relierTenantID, notificationID)
	if err != nil {
		return Notice{}, err
	}
	if n.State != NotificationDispatched {
		return n, nil
	}
	err = p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, NotificationLockRef(p.platform, notificationID)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[NotificationState]{
			Machine: NotificationMachine, Table: "change_notifications", IDColumn: "notification_id",
			ID: notificationID, TenantID: p.platform,
			Command: applier.Command{Trigger: TriggerFetch,
				Actor: applier.Actor{Kind: fsm.ActorRelier, ID: principal}, CommandID: commandID},
		})
		if fsm.IsCode(err, fsm.CodeIllegalTransition) {
			// Fetched twice at once, or superseded in between. What the relier
			// is reading is still the record.
			return nil
		}
		return err
	})
	if err != nil {
		return Notice{}, err
	}
	return p.notice(ctx, relierTenantID, notificationID)
}

func (p *Propagations) notice(ctx context.Context, relierTenantID, notificationID uuid.UUID) (Notice, error) {
	rows, err := p.db.Query(ctx, `
		SELECT n.notification_id, n.link_id, n.class, g.propagation_seq, l.issuer_lineage_ref,
		       n.from_lineage_seq, n.to_lineage_seq, n.predecessor_status, n.changed_claims_in_scope,
		       n.successor_retrievable, n.state, coalesce(n.outcome, ''), n.ack_due_at, n.acknowledged_at,
		       n.created_at
		  FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		  JOIN reliance_links l ON l.link_id = n.link_id
		 WHERE n.notification_id = $1 AND n.relier_tenant_id = $2
		   AND n.state <> 'PENDING' AND n.state <> 'RETRY_PENDING'`, notificationID, relierTenantID)
	if err != nil {
		return Notice{}, fmt.Errorf("kycchange: read the notice: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return Notice{}, fsm.NotFound("notification %s does not exist", notificationID)
	}
	return scanNotice(rows)
}

// AckRequest is a relier's answer: what it did, and the lineage position it now
// stands on.
type AckRequest struct {
	TenantID       uuid.UUID
	NotificationID uuid.UUID
	Outcome        string
	// LineageSeq is the position the relier has applied. For APPLIED it is the
	// successor's; for every other outcome it is what the relier still holds.
	LineageSeq int
	Principal  string
	CommandID  string
}

// Reason codes an acknowledgement can be refused with.
const (
	ReasonUnknownOutcome = "UNKNOWN_OUTCOME"
	ReasonSequenceBehind = "LINEAGE_SEQ_BEHIND_NOTICE"
	ReasonNotApplicable  = "NOTIFICATION_NOT_OPEN"
)

// Acknowledge records what the relier did about one notice, and moves its
// dependent state under the sequence rule.
//
// An acknowledgement is the relier's statement about its own customer, so it is
// never inferred and never written on the relier's behalf. A stale one — a
// position the relier has already passed, because a newer change reached it
// first — is not an error: it is recorded as SUPERSEDED_LOCALLY, and what the
// relier has applied is left where it is (§C.1 rule 2).
func (p *Propagations) Acknowledge(ctx context.Context, req AckRequest) (Notice, error) {
	switch {
	case req.TenantID == uuid.Nil || req.NotificationID == uuid.Nil || req.CommandID == "":
		return Notice{}, errors.New("kycchange: an acknowledgement names its tenant, notification and command")
	case req.Principal == "":
		return Notice{}, errors.New("kycchange: an acknowledgement names who made it")
	case !slices.Contains(Outcomes, req.Outcome):
		return Notice{}, fsm.PreconditionFailed(ReasonUnknownOutcome, "%q is not an outcome", req.Outcome)
	case req.LineageSeq <= 0:
		return Notice{}, fsm.PreconditionFailed(ReasonSequenceBehind,
			"an acknowledgement names the lineage position the relier stands on")
	}
	n, err := p.notice(ctx, req.TenantID, req.NotificationID)
	if err != nil {
		return Notice{}, err
	}
	if n.State == NotificationAcknowledged || n.State == NotificationSuperseded ||
		n.State == NotificationFailed {
		// Already answered, or retired by a newer change. Answering again
		// changes nothing, and the record stands as it is.
		return n, nil
	}
	outcome := req.Outcome
	applied, err := p.appliedSeq(ctx, n.LinkID)
	if err != nil {
		return Notice{}, err
	}
	if req.Outcome == OutcomeApplied && req.LineageSeq <= applied {
		// The relier is telling the platform about a position it has already
		// passed — a notice answered late, after a newer credential was
		// applied through another channel. The answer is kept; nothing moves.
		outcome = OutcomeSupersededLocally
	}
	if n.ToLineageSeq != nil && req.Outcome == OutcomeApplied && req.LineageSeq < *n.ToLineageSeq {
		return Notice{}, fsm.PreconditionFailed(ReasonSequenceBehind,
			"this notice is about position %d; the acknowledgement names %d", *n.ToLineageSeq, req.LineageSeq)
	}
	actor := applier.Actor{Kind: fsm.ActorRelier, ID: req.Principal}
	err = p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, NotificationLockRef(p.platform, req.NotificationID)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[NotificationState]{
			Machine: NotificationMachine, Table: "change_notifications", IDColumn: "notification_id",
			ID: req.NotificationID, TenantID: p.platform,
			Columns: map[string]any{"outcome": outcome, "acknowledged_at": applier.Now,
				"acknowledged_by": req.Principal},
			Command: applier.Command{Trigger: TriggerAcknowledge, Actor: actor, CommandID: req.CommandID,
				ReasonCodes: []string{outcome},
				Payload: map[string]any{"outcome": outcome, "lineage_seq": req.LineageSeq,
					"link_id": n.LinkID.String()}},
			Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[NotificationState]) error {
				if outcome != OutcomeApplied {
					// Only applying moves what the relier stands on. Declining,
					// stopping reliance and rejecting are answers about this
					// notice, not about the customer's current position.
					return nil
				}
				return upsertDependentState(ctx, tx, req.TenantID, n.LinkID, req.LineageSeq,
					req.NotificationID)
			},
		})
		return err
	})
	if err != nil {
		return Notice{}, err
	}
	// Every dependent has answered: the propagation is done. One that still
	// has dependents waiting stays open until they answer or the window
	// closes.
	if err := p.settle(ctx, req.NotificationID); err != nil {
		return Notice{}, err
	}
	return p.notice(ctx, req.TenantID, req.NotificationID)
}

// settle completes the propagation this notification belongs to, once every
// one of its notifications has reached a final state.
func (p *Propagations) settle(ctx context.Context, notificationID uuid.UUID) error {
	var (
		propagation uuid.UUID
		state       string
		open        int
	)
	if err := p.db.QueryRow(ctx, `
		SELECT g.propagation_id, g.state,
		       count(*) FILTER (WHERE o.state NOT IN ('ACKNOWLEDGED', 'FAILED', 'SUPERSEDED'))
		  FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		  JOIN change_notifications o ON o.propagation_id = g.propagation_id
		 WHERE n.notification_id = $1
		 GROUP BY g.propagation_id, g.state`, notificationID).Scan(&propagation, &state, &open); err != nil {
		return fmt.Errorf("kycchange: count the dependents still to answer: %w", err)
	}
	if open > 0 || PropagationState(state) != PropagationTracking {
		return nil
	}
	return p.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, PropagationLockRef(p.platform, propagation)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[PropagationState]{
			Machine: PropagationMachine, Table: "change_propagations", IDColumn: "propagation_id",
			ID: propagation, TenantID: p.platform,
			Command: applier.Command{Trigger: TriggerAllAnswered, Actor: p.service(),
				CommandID: "answered:" + propagation.String()},
		})
		if fsm.IsCode(err, fsm.CodeIllegalTransition) {
			// The window closed first, or another acknowledgement completed it.
			return nil
		}
		return err
	})
}

// appliedSeq is the lineage position this dependent has applied, or zero if it
// has applied none.
func (p *Propagations) appliedSeq(ctx context.Context, linkID uuid.UUID) (int, error) {
	var applied int
	err := p.db.QueryRow(ctx, `SELECT applied_lineage_seq FROM dependent_states WHERE link_id = $1`,
		linkID).Scan(&applied)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("kycchange: read what the dependent has applied: %w", err)
	}
	return applied, nil
}

// upsertDependentState records the position the relier now stands on. The
// comparison is in the statement, so two acknowledgements racing cannot move a
// dependent backwards whichever lands second.
func upsertDependentState(ctx context.Context, tx pgx.Tx, relierTenantID, linkID uuid.UUID, seq int,
	notificationID uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO dependent_states (link_id, tenant_id, applied_lineage_seq, last_notification_id)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (link_id) DO UPDATE
		   SET applied_lineage_seq = GREATEST(dependent_states.applied_lineage_seq, excluded.applied_lineage_seq),
		       last_notification_id = CASE
		           WHEN excluded.applied_lineage_seq > dependent_states.applied_lineage_seq
		           THEN excluded.last_notification_id ELSE dependent_states.last_notification_id END,
		       applied_at = CASE
		           WHEN excluded.applied_lineage_seq > dependent_states.applied_lineage_seq
		           THEN now() ELSE dependent_states.applied_at END`,
		linkID, relierTenantID, seq, notificationID)
	if err != nil {
		return fmt.Errorf("kycchange: record what the dependent applied: %w", err)
	}
	return nil
}

// Applied is what a relier has applied for one of its links.
type Applied struct {
	LinkID             uuid.UUID
	AppliedLineageSeq  int
	LastNotificationID *uuid.UUID
	AppliedAt          time.Time
}

// AppliedState is the relier's own record of where it stands on a link.
func (p *Propagations) AppliedState(ctx context.Context, relierTenantID, linkID uuid.UUID) (Applied, error) {
	var a Applied
	a.LinkID = linkID
	err := p.db.QueryRow(ctx, `
		SELECT applied_lineage_seq, last_notification_id, applied_at FROM dependent_states
		 WHERE link_id = $1 AND tenant_id = $2`, linkID, relierTenantID).
		Scan(&a.AppliedLineageSeq, &a.LastNotificationID, &a.AppliedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Applied{}, fsm.NotFound("this link has applied nothing")
	}
	if err != nil {
		return Applied{}, fmt.Errorf("kycchange: read the dependent's state: %w", err)
	}
	return a, nil
}
