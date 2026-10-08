package reliance

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// R-24: telling the reliers whose links rest on a finding that has been
// withdrawn.
//
// Flow F's third trigger. A provider is found spoofable, or a stand-in is found
// to have been accepted where it should not have been, and the evidence it
// produced is invalidated. `reliance_link_basis` has named every finding each
// link rested on since Phase 1B, so the question "what rested on this?" was
// always answerable — nothing asked it.

// NoticeEvidenceInvalidated is what a relier is told when a finding under one
// of its links was withdrawn.
const NoticeEvidenceInvalidated = "EVIDENCE_INVALIDATED"

// EvidenceTopic is the evidence machine's own outbox topic.
const EvidenceTopic = "evidence"

// Reason classes for a withdrawn finding. Classes, not the recording
// institution's own reason codes, for the same reason as a revocation's.
const (
	ClassProviderCompromise = "PROVIDER_COMPROMISE"
	ClassModelRecall        = "MODEL_RECALL"
	ClassEvidenceWithdrawn  = "EVIDENCE_WITHDRAWN"
)

// Review tasks a withdrawn finding opens.
const (
	// TaskRelianceReview asks a relier whether a link still stands.
	TaskRelianceReview = "RELIANCE_REVIEW"
	// TaskDecisionReview asks the institution that recorded the finding whether
	// the decision that consumed it still stands.
	TaskDecisionReview = "DECISION_REVIEW"
)

// subjectSession is a decision's subject, in its own institution's vocabulary.
const subjectSession = "verification_session"

// Evidence routes one evidence event. Only a withdrawal concerns anybody.
func (r *Router) Evidence(ctx context.Context, m outbox.Message) error {
	e, err := r.event(ctx, m.EventID)
	if err != nil {
		return err
	}
	if e.eventType != "EvidenceInvalidated" {
		return nil
	}
	class, err := r.invalidationClass(ctx, e.aggregateID)
	if err != nil {
		return err
	}
	if err := r.reviewDecision(ctx, e, class); err != nil {
		return err
	}
	_, err = r.EvidenceInvalidated(ctx, e.id, e.aggregateID, class)
	return err
}

// EvidenceInvalidated tells every relier whose link rests on this finding,
// opens a review task for each, and returns how many were told.
//
// A notice and a task, and nothing else. No link is suspended, no decision
// reversed: the evidence machine's own doc says this opens review tasks rather
// than a cascade, and it is right. Whether a finding that later proved unsound
// actually changes an onboarding decision depends on what else that decision
// rested on, which the relier knows and the platform does not. Suspending
// automatically would also mean one bad provider could sever every link that
// ever used it, which is a larger harm than the one being corrected.
//
// What the platform owes is that the question reaches the people who have to
// answer it.
func (r *Router) EvidenceInvalidated(ctx context.Context, sourceEventID, evidenceID uuid.UUID,
	reasonClass string) (int, error) {
	if sourceEventID == uuid.Nil || evidenceID == uuid.Nil {
		return 0, fmt.Errorf("reliance: an invalidation names its event and its evidence")
	}
	e, err := r.event(ctx, sourceEventID)
	if err != nil {
		return 0, err
	}
	links, err := r.restingOn(ctx, evidenceID)
	if err != nil {
		return 0, err
	}
	for _, l := range links {
		l := l
		err := r.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
			if err := r.write(ctx, u, e, l, NoticeEvidenceInvalidated, reasonClass); err != nil {
				return err
			}
			return openTask(ctx, u, task{
				tenantID: l.tenantID, institutionID: l.institutionID, taskType: TaskRelianceReview,
				subjectType: subjectLink, subjectID: l.linkID, reasonClass: reasonClass, sourceEventID: e.id,
			})
		})
		if err != nil {
			return 0, err
		}
	}
	return len(links), nil
}

// reviewDecision opens a task for the institution that recorded the finding,
// about the session whose decision consumed it. A finding nothing consumed
// asks nobody anything.
func (r *Router) reviewDecision(ctx context.Context, e event, class string) error {
	var (
		tenantID, institutionID, sessionID uuid.UUID
		consumedBy                         *uuid.UUID
	)
	err := r.db.QueryRow(ctx, `
		SELECT tenant_id, institution_id, session_id, consumed_by FROM evidence WHERE evidence_id = $1`,
		e.aggregateID).Scan(&tenantID, &institutionID, &sessionID, &consumedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reliance: read the withdrawn finding: %w", err)
	}
	if consumedBy == nil {
		return nil
	}
	return r.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		return openTask(ctx, u, task{
			tenantID: tenantID, institutionID: institutionID, taskType: TaskDecisionReview,
			subjectType: subjectSession, subjectID: sessionID, reasonClass: class, sourceEventID: e.id,
		})
	})
}

// invalidationClass is the class a withdrawal belongs to, read from the
// finding's own status history.
func (r *Router) invalidationClass(ctx context.Context, evidenceID uuid.UUID) (string, error) {
	var reason *string
	err := r.db.QueryRow(ctx, `
		SELECT reason_code FROM evidence_status_events
		 WHERE evidence_id = $1 AND status = 'INVALIDATED' ORDER BY at DESC LIMIT 1`, evidenceID).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && reason == nil) {
		return ClassEvidenceWithdrawn, nil
	}
	if err != nil {
		return "", fmt.Errorf("reliance: read why the finding was withdrawn: %w", err)
	}
	switch *reason {
	case "PROVIDER_COMPROMISED", "STAND_IN_ACCEPTED":
		return ClassProviderCompromise, nil
	case "MODEL_RECALLED":
		return ClassModelRecall, nil
	}
	return ClassEvidenceWithdrawn, nil
}

// restingOn is which links named this finding in their basis.
//
// The basis records five kinds of finding and any of them may be the one
// withdrawn, so all five are searched rather than the one somebody expected to
// matter.
func (r *Router) restingOn(ctx context.Context, evidenceID uuid.UUID) ([]reached, error) {
	rows, err := r.db.Query(ctx, `
		SELECT l.link_id, l.tenant_id, l.relier_institution_id, l.state
		  FROM reliance_link_basis b
		  JOIN reliance_links l ON l.link_id = b.link_id
		 WHERE $1 IN (b.authenticity_evidence_id, b.validity_evidence_id, b.liveness_evidence_id,
		              b.holder_match_evidence_id, b.reuse_evidence_id)
		 ORDER BY l.link_id`, evidenceID)
	if err != nil {
		return nil, fmt.Errorf("reliance: find what rested on a finding: %w", err)
	}
	defer rows.Close()
	var out []reached
	for rows.Next() {
		var l reached
		var state string
		if err := rows.Scan(&l.linkID, &l.tenantID, &l.institutionID, &state); err != nil {
			return nil, err
		}
		l.state = State(state)
		out = append(out, l)
	}
	return out, rows.Err()
}
