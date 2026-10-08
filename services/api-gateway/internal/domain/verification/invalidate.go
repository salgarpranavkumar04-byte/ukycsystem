package verification

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Withdrawing a finding (P2.9, R-24).
//
// The machine has had INVALIDATED since Phase 1; nothing invoked it. This is
// the operation that does, and the only thing it does is say the finding can no
// longer be trusted, and why. What rested on it is the reliance router's
// business, reached through the event this writes.

// Why a finding is withdrawn. Codes, not prose: a reason that could carry a
// sentence could carry a name.
const (
	// InvalidationProviderCompromised: the provider that produced it was found
	// spoofable or compromised.
	InvalidationProviderCompromised = "PROVIDER_COMPROMISED"
	// InvalidationModelRecalled: the model that produced it was recalled.
	InvalidationModelRecalled = "MODEL_RECALLED"
	// InvalidationStandInAccepted: a stand-in's finding was accepted where a
	// real provider's was required.
	InvalidationStandInAccepted = "STAND_IN_ACCEPTED"
	// InvalidationReviewerFinding: a reviewer found the finding unsound.
	InvalidationReviewerFinding = "REVIEWER_FINDING"
)

// ReasonInvalidationUnknown refuses a reason that is not one of the codes.
const ReasonInvalidationUnknown = "INVALIDATION_REASON_UNKNOWN"

var invalidationReasons = map[string]bool{
	InvalidationProviderCompromised: true,
	InvalidationModelRecalled:       true,
	InvalidationStandInAccepted:     true,
	InvalidationReviewerFinding:     true,
}

// InvalidateRequest withdraws one finding.
type InvalidateRequest struct {
	// TenantID owns the evidence. Another tenant's finding does not exist.
	TenantID   uuid.UUID
	EvidenceID uuid.UUID
	// Actor is the institution that recorded the finding, or governance.
	Actor     applier.Actor
	Reason    string
	CommandID string
	RequestID string
}

// InvalidateEvidence withdraws a finding. No decision is reversed: the event
// it writes opens review tasks for whatever consumed it.
func (c *Checks) InvalidateEvidence(ctx context.Context, req InvalidateRequest) error {
	if req.TenantID == uuid.Nil || req.EvidenceID == uuid.Nil || strings.TrimSpace(req.CommandID) == "" {
		return errors.New("verification: an invalidation names its tenant, its evidence and its command")
	}
	if !invalidationReasons[req.Reason] {
		return fsm.PreconditionFailed(ReasonInvalidationUnknown, "%q is not a reason a finding is withdrawn for", req.Reason)
	}
	return c.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, evidenceLock(req.TenantID, req.EvidenceID)); err != nil {
			return err
		}
		res, err := applier.ApplyIn(ctx, u, applier.Change[EvidenceState]{
			Machine: EvidenceMachine, Table: "evidence", IDColumn: "evidence_id",
			ID: req.EvidenceID, TenantID: req.TenantID,
			Command: applier.Command{
				Trigger: TriggerInvalidateEvidence, Actor: req.Actor, CommandID: req.CommandID,
				RequestID: req.RequestID, ReasonCodes: []string{req.Reason},
				Payload: map[string]any{"reason": req.Reason},
			},
		})
		if err != nil || res.Replayed {
			return err
		}
		if err := insertStatusEvent(ctx, u.Tx(), req.EvidenceID, req.TenantID, EvidenceInvalidated, req.Reason,
			nil, req.Actor.ID); err != nil {
			return fmt.Errorf("verification: record the invalidation: %w", err)
		}
		return nil
	})
}
