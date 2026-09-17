package verification

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Reason codes the orchestrator writes on checks and evidence.
const (
	// ReasonSessionEnded cancels checks a session no longer needs.
	ReasonSessionEnded = "SESSION_ENDED"
)

// CheckLockRef names a check for Unit.Lock.
func CheckLockRef(ref CheckRef) applier.LockRef { return checkLock(ref) }

// EvidenceLockRef names an evidence record for Unit.Lock.
func EvidenceLockRef(tenantID, evidenceID uuid.UUID) applier.LockRef {
	return evidenceLock(tenantID, evidenceID)
}

// Querier reads rows.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// OutstandingChecks lists a session's checks that have not finished.
func OutstandingChecks(ctx context.Context, q Querier, tenantID, sessionID uuid.UUID) ([]CheckRef, error) {
	rows, err := q.Query(ctx, `
		SELECT check_id FROM verification_checks
		 WHERE tenant_id = $1 AND session_id = $2 AND state IN ('REQUESTED', 'IN_PROGRESS')
		 ORDER BY check_id`, tenantID, sessionID)
	if err != nil {
		return nil, fmt.Errorf("verification: list outstanding checks: %w", err)
	}
	defer rows.Close()
	var out []CheckRef
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, CheckRef{TenantID: tenantID, CheckID: id})
	}
	return out, rows.Err()
}

// CancelIn cancels a check inside a caller's unit, which must have locked it.
// A check that finished meanwhile is left as it is: the caller's intent was to
// stop outstanding work, and there is none.
func (c *Checks) CancelIn(ctx context.Context, u *applier.Unit, ref CheckRef, commandID string) error {
	var state string
	if err := u.Tx().QueryRow(ctx, `SELECT state FROM verification_checks WHERE check_id = $1`, ref.CheckID).Scan(&state); err != nil {
		return fmt.Errorf("verification: read check: %w", err)
	}
	if CheckState(state) != CheckRequested && CheckState(state) != CheckInProgress {
		return nil
	}
	_, err := applier.ApplyIn(ctx, u, applier.Change[CheckState]{
		Machine: CheckMachine, Table: "verification_checks", IDColumn: "check_id",
		ID: ref.CheckID, TenantID: ref.TenantID,
		Command: c.commandWith(TriggerCancelCheck, commandID+":cancel:"+ref.CheckID.String(),
			map[string]any{"reason": ReasonSessionEnded}),
	})
	return err
}

// ConsumeEvidenceIn marks evidence consumed by the decision that rests on it,
// inside a caller's unit that has locked it. Consumption is single-use, and the
// database refuses a second consumer.
func (c *Checks) ConsumeEvidenceIn(ctx context.Context, u *applier.Unit, tenantID, evidenceID, consumer uuid.UUID, commandID string) error {
	res, err := applier.ApplyIn(ctx, u, applier.Change[EvidenceState]{
		Machine: EvidenceMachine, Table: "evidence", IDColumn: "evidence_id",
		ID: evidenceID, TenantID: tenantID,
		Columns: map[string]any{"consumed_by": consumer},
		Command: c.commandWith(TriggerConsumeEvidence, commandID+":consume:"+evidenceID.String(),
			map[string]any{"consumed_by": consumer.String()}),
	})
	if err != nil || res.Replayed {
		return err
	}
	return insertStatusEvent(ctx, u.Tx(), evidenceID, tenantID, EvidenceConsumed, "", &consumer, c.actorID)
}

// ReasonAttemptCapReached refuses a re-run past the check's attempt cap.
const ReasonAttemptCapReached = "ATTEMPT_CAP_REACHED"

// RerunRequest asks for one more attempt at a finished check.
type RerunRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	CheckType     EvidenceType
	SubjectRef    string
	CommandID     string
}

// Rerun schedules the next attempt at a check whose latest attempt has
// finished — a reviewer asking for new evidence. It stays inside the attempt
// cap: review is bounded, not a way round the retry limit. When the new attempt
// completes, its evidence supersedes the earlier attempts'.
func (c *Checks) Rerun(ctx context.Context, req RerunRequest) (CheckRef, error) {
	var (
		latest     uuid.UUID
		attemptNo  int
		attemptCap int
		state      string
		providerID string
	)
	err := c.db.QueryRow(ctx, `
		SELECT check_id, attempt_no, attempt_cap, state, provider_id FROM verification_checks
		 WHERE tenant_id = $1 AND session_id = $2 AND check_type = $3 AND subject_ref = $4
		 ORDER BY attempt_no DESC LIMIT 1`, req.TenantID, req.SessionID, string(req.CheckType), req.SubjectRef).
		Scan(&latest, &attemptNo, &attemptCap, &state, &providerID)
	if err != nil {
		return CheckRef{}, fmt.Errorf("verification: find the check to re-run: %w", err)
	}
	if CheckState(state) == CheckRequested || CheckState(state) == CheckInProgress {
		return CheckRef{TenantID: req.TenantID, CheckID: latest}, nil
	}
	if attemptNo >= attemptCap {
		return CheckRef{}, fsm.PreconditionFailed(ReasonAttemptCapReached, "%s on %s has used all %d attempts", req.CheckType, req.SubjectRef, attemptCap)
	}
	id := uuid.Must(uuid.NewV7())
	var created uuid.UUID
	err = c.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, c.checkCreation(checkCreation{
			checkID: id, tenantID: req.TenantID, instID: req.InstitutionID, sessionID: req.SessionID,
			checkType: req.CheckType, subjectRef: req.SubjectRef, providerID: providerID,
			attemptNo: attemptNo + 1, attemptCap: attemptCap, supersedes: &latest, commandID: req.CommandID,
		}))
		created = res.AggregateID
		return err
	})
	if err != nil {
		return CheckRef{}, err
	}
	return CheckRef{TenantID: req.TenantID, CheckID: created}, nil
}
