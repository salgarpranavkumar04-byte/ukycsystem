package onboarding

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/reuse"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// applyDecision carries out the standing automated decision.
func (o *Orchestrator) applyDecision(ctx context.Context, s session) (Step, error) {
	standing, err := policy.Current(ctx, o.DB, s.tenantID, s.id)
	if err != nil {
		return Step{}, err
	}
	switch standing.Decision.Outcome {
	case policy.OutcomeVerified:
		if s.sessionType == gates.SessionReuse {
			return o.verifyReuse(ctx, s, standing, verification.TriggerApplyVerified, o.service())
		}
		return o.verify(ctx, s, standing, verification.TriggerApplyVerified, o.service())
	case policy.OutcomeRejected:
		return o.reject(ctx, s, verification.TriggerApplyRejected, o.service())
	case policy.OutcomeManualReview:
		return o.openReview(ctx, s)
	case policy.OutcomeStepUp:
		return o.openStepUp(ctx, s)
	}
	return Step{}, fmt.Errorf("onboarding: decision %s has unknown outcome %q", standing.DecisionID, standing.Decision.Outcome)
}

// finishReview completes a resolution whose decision is recorded but whose
// effects did not finish, attributing the completion to the reviewer who
// resolved it. Otherwise the session is waiting for a reviewer.
func (o *Orchestrator) finishReview(ctx context.Context, s session) (Step, error) {
	standing, err := policy.Current(ctx, o.DB, s.tenantID, s.id)
	if err != nil {
		return Step{}, err
	}
	if standing.Decision.Type != policy.TypeManualReviewResolution {
		return Step{From: s.state, To: s.state, Waiting: WaitingForReviewer}, nil
	}
	reviewer := applier.Actor{Kind: fsm.ActorReviewer, ID: standing.DecidedBy}
	if standing.Decision.Outcome == policy.OutcomeVerified {
		if s.sessionType == gates.SessionReuse {
			return o.verifyReuse(ctx, s, standing, verification.TriggerResolveVerified, reviewer)
		}
		return o.verify(ctx, s, standing, verification.TriggerResolveVerified, reviewer)
	}
	return o.reject(ctx, s, verification.TriggerResolveRejected, reviewer)
}

// verify applies VERIFIED effects (§11.5), then moves the session:
// the block activated with the verified claims (or a refresh version
// appended), the documents' raw material retained, and the evidence consumed
// by the decision in the same unit as the session transition.
func (o *Orchestrator) verify(ctx context.Context, s session, standing policy.Stored, trigger fsm.Trigger, actor applier.Actor) (Step, error) {
	if s.blockID == nil {
		return Step{}, errors.New("onboarding: a verified onboarding session has no block")
	}
	claims, lookup, ovdIDs, err := o.claims(ctx, s)
	if err != nil {
		return Step{}, err
	}
	evidence, err := o.liveEvidence(ctx, s)
	if err != nil {
		return Step{}, err
	}
	req := identityblock.VersionRequest{
		TenantID: s.tenantID, InstitutionID: s.institutionID, BlockID: *s.blockID,
		SessionID: s.id, DecisionID: standing.DecisionID, Claims: claims, Lookup: lookup,
		OVDRecordIDs: ovdIDs, EvidenceIDs: evidence, RiskCategory: o.cfg.RiskCategory,
		CommandID: once(s, "block-version"),
	}
	if s.subtype == "CDD_REFRESH" {
		_, _, err = o.Blocks.AppendVersion(ctx, req)
	} else {
		if err := o.enroll(ctx, s); err != nil {
			return Step{}, err
		}
		err = o.Blocks.Activate(ctx, req)
	}
	if err != nil {
		// A VERIFIED decision is recorded only while the session holds its
		// person (reserveSubject), so activation cannot meet a duplicate. If it
		// ever did, the block must not be activated beside another, and the
		// error surfaces in the sweep's log rather than passing as a lost race.
		return Step{}, err
	}
	if err := o.retainMaterials(ctx, s); err != nil {
		return Step{}, err
	}

	cmd := step(s, string(trigger))
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := []applier.LockRef{sessionLock(s)}
		for _, e := range evidence {
			refs = append(refs, verification.EvidenceLockRef(s.tenantID, e))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		res, err := o.move(ctx, u, s, trigger, actor, cmd, nil, nil)
		if err != nil || res.Replayed {
			return err
		}
		for _, e := range evidence {
			if err := o.Checks.ConsumeEvidenceIn(ctx, u, s.tenantID, e, standing.DecisionID, cmd); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: verification.StateVerified}, nil
}

// verifyReuse applies a verified reuse session's effects (§8.5): the relier's
// block holds the claims the holder disclosed to it, and the relier's graph
// holds one link to the lineage it relied on.
//
// The block is activated first, on its own, as an initial onboarding's is. The
// link, its basis and the router mapping are then written in the same unit as
// the session's move to VERIFIED — in that order, because the database refuses
// a basis whose reuse session has not verified (invariant I11). So a link cannot
// exist without the decision behind it, and a session cannot reach VERIFIED
// while its link is refused: if the relier's graph will not take it, the session
// stays where it is and says why.
func (o *Orchestrator) verifyReuse(ctx context.Context, s session, standing policy.Stored, trigger fsm.Trigger,
	actor applier.Actor) (Step, error) {
	if o.Reuse == nil {
		return Step{}, errors.New("onboarding: a reuse session needs the reuse effects")
	}
	if s.blockID == nil {
		return Step{}, errors.New("onboarding: a verified reuse session has no block")
	}
	prepared, err := o.Reuse.Prepare(ctx, reuse.Request{
		TenantID: s.tenantID, InstitutionID: s.institutionID, SessionID: s.id, BlockID: *s.blockID,
		DecisionID: standing.DecisionID, PolicyVersion: s.planVersion, CommandID: once(s, "reuse"),
	}, o.cfg.RiskCategory)
	if err != nil {
		return Step{}, err
	}
	if err := o.Reuse.ActivateBlock(ctx, prepared); err != nil {
		return Step{}, err
	}

	cmd := step(s, string(trigger))
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := append([]applier.LockRef{sessionLock(s)}, o.Reuse.Locks(prepared)...)
		for _, e := range prepared.EvidenceIDs {
			refs = append(refs, verification.EvidenceLockRef(s.tenantID, e))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		res, err := o.move(ctx, u, s, trigger, actor, cmd, nil, nil)
		if err != nil || res.Replayed {
			return err
		}
		for _, e := range prepared.EvidenceIDs {
			if err := o.Checks.ConsumeEvidenceIn(ctx, u, s.tenantID, e, standing.DecisionID, cmd); err != nil {
				return err
			}
		}
		_, err = o.Reuse.ApplyIn(ctx, u, prepared)
		return err
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: verification.StateVerified}, nil
}

// reject applies REJECTED effects: an initial session's provisional block is
// discarded, which destroys any enrolled reference with it.
func (o *Orchestrator) reject(ctx context.Context, s session, trigger fsm.Trigger, actor applier.Actor) (Step, error) {
	if err := o.discardBlock(ctx, s); err != nil {
		return Step{}, err
	}
	step, err := o.simple(ctx, s, trigger, actor)
	return step, err
}

func (o *Orchestrator) discardBlock(ctx context.Context, s session) error {
	// A refresh's block is not the session's to discard; a session that
	// provisioned its own — an initial onboarding or a reuse — leaves nothing
	// standing. The state check below is what decides either way.
	if s.blockID == nil || s.subtype == "CDD_REFRESH" {
		return nil
	}
	block, err := identityblock.Load(ctx, o.DB, s.tenantID, *s.blockID)
	if err != nil {
		return err
	}
	if block.State != identityblock.StateProvisional {
		return nil
	}
	return o.Blocks.Discard(ctx, s.tenantID, *s.blockID, once(s, "discard-block"))
}

// openReview routes the session to a reviewer, with the policy's SLA.
// openStepUp parks the session until the customer supplies what was asked for.
//
// Unlike a review it sets no due date of its own: a reviewer is staff with an
// SLA, a customer is not, and the only deadline that applies to them is the
// session's own expiry — which already exists and already sweeps.
func (o *Orchestrator) openStepUp(ctx context.Context, s session) (Step, error) {
	// A step-up asks the customer to try again, so there has to be a try left
	// somewhere. An UNKNOWN the orchestrator retries can use a whole attempt cap
	// before the decision is made, and parking a session to wait for an attempt
	// nobody can make is a trap that ends in expiry; where nothing at all can be
	// attempted again, it goes to a human instead, which is what it would have
	// done before step-up existed.
	//
	// This is deliberately the weak form of the check: it proves some check can
	// be attempted again, not that the one the policy was unhappy about can.
	// Narrowing it to the evidence named in the decision's reasons is worth
	// doing and is not done here.
	room, err := o.attemptsRemain(ctx, s)
	if err != nil {
		return Step{}, err
	}
	if !room {
		return o.openReview(ctx, s)
	}
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, sessionLock(s)); err != nil {
			return err
		}
		_, err := o.move(ctx, u, s, verification.TriggerOpenStepUp, o.service(),
			step(s, string(verification.TriggerOpenStepUp)), nil, nil)
		return err
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: verification.StateStepUpRequired}, nil
}

// attemptsRemain reports whether the latest attempt of any check in the session
// still has room under its cap.
func (o *Orchestrator) attemptsRemain(ctx context.Context, s session) (bool, error) {
	var room bool
	if err := o.DB.QueryRow(ctx, `
		SELECT EXISTS (
		  SELECT 1 FROM verification_checks k
		   WHERE k.session_id = $1 AND k.attempt_no < k.attempt_cap
		     AND NOT EXISTS (SELECT 1 FROM verification_checks later
		                      WHERE later.session_id = k.session_id
		                        AND later.check_type = k.check_type
		                        AND later.subject_ref = k.subject_ref
		                        AND later.attempt_no > k.attempt_no))`, s.id).Scan(&room); err != nil {
		return false, fmt.Errorf("onboarding: look for a remaining attempt: %w", err)
	}
	return room, nil
}

func (o *Orchestrator) openReview(ctx context.Context, s session) (Step, error) {
	_, pctx, err := o.policyContext(s)
	if err != nil {
		return Step{}, err
	}
	sla := pctx.ReviewSLA
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, sessionLock(s)); err != nil {
			return err
		}
		_, err := o.move(ctx, u, s, verification.TriggerOpenReview, o.service(), step(s, string(verification.TriggerOpenReview)),
			map[string]any{"review_due_at": applier.Now},
			func(ctx context.Context, tx pgx.Tx, _ applier.Applied[verification.State]) error {
				_, err := tx.Exec(ctx, `UPDATE verification_sessions SET review_due_at = now() + make_interval(secs => $1) WHERE session_id = $2`,
					sla.Seconds(), s.id)
				return err
			})
		return err
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: verification.StateManualReview}, nil
}

func (o *Orchestrator) retainMaterials(ctx context.Context, s session) error {
	rows, err := o.DB.Query(ctx, `
		SELECT material_id FROM raw_document_materials
		 WHERE tenant_id = $1 AND session_id = $2 AND state = 'STAGED_ENCRYPTED' ORDER BY material_id`, s.tenantID, s.id)
	if err != nil {
		return fmt.Errorf("onboarding: list materials: %w", err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := o.Materials.Retain(ctx, s.tenantID, id, once(s, "retain:"+id.String())); err != nil && !raced(err) {
			return err
		}
	}
	return nil
}

func (o *Orchestrator) liveEvidence(ctx context.Context, s session) ([]uuid.UUID, error) {
	rows, err := o.DB.Query(ctx, `
		SELECT evidence_id FROM evidence WHERE tenant_id = $1 AND session_id = $2 AND state = 'ACTIVE' ORDER BY evidence_id`,
		s.tenantID, s.id)
	if err != nil {
		return nil, fmt.Errorf("onboarding: list evidence: %w", err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- review

// ResolveRequest is a reviewer's resolution.
type ResolveRequest struct {
	TenantID    uuid.UUID
	SessionID   uuid.UUID
	ReviewerID  string
	Outcome     policy.Outcome
	ReasonCodes []string
	CommandID   string
}

// ResolveReview records a reviewer's resolution and carries it out.
//
// The gates are evaluated again now, over the evidence as it stands, and a
// reviewer cannot verify over a failed gate (§28.4). The resolution supersedes
// the MANUAL_REVIEW decision rather than editing it.
func (o *Orchestrator) ResolveReview(ctx context.Context, req ResolveRequest) (Step, error) {
	if req.CommandID == "" || strings.TrimSpace(req.ReviewerID) == "" {
		return Step{}, errors.New("onboarding: a resolution needs a reviewer and a command")
	}
	s, err := o.load(ctx, o.DB, req.TenantID, req.SessionID)
	if err != nil {
		return Step{}, err
	}
	if s.state != verification.StateManualReview {
		return Step{}, fsm.Conflict("session %s is %s, not in manual review", s.id, s.state)
	}
	pol, _, err := o.policyContext(s)
	if err != nil {
		return Step{}, err
	}
	standing, err := policy.Current(ctx, o.DB, s.tenantID, s.id)
	if err != nil {
		return Step{}, err
	}
	if standing.Decision.Type != policy.TypeManualReviewResolution {
		in, err := gates.Load(ctx, o.DB, s.tenantID, s.id, o.cfg.Env)
		if err != nil {
			return Step{}, err
		}
		verdict, err := gates.Evaluate(in)
		if err != nil {
			return Step{}, err
		}
		decision, err := pol.Resolve(policy.Resolution{
			SessionType: s.sessionType, Subtype: s.subtype, Outcome: req.Outcome, ReasonCodes: req.ReasonCodes,
			ReviewerID: req.ReviewerID, SessionCreatedBy: s.createdBy, Gates: verdict,
			PriorOutcome: standing.Decision.Outcome, ScoreResultID: standing.Decision.ScoreResultID,
		})
		if err != nil {
			return Step{}, err
		}
		// A reviewer can verify a session only while it can hold its person.
		// Another block holding them — an earlier customer record, or a
		// concurrent onboarding that has since verified — refuses the
		// resolution here, where the reviewer can still reject instead,
		// rather than after a VERIFIED resolution nothing could apply.
		if decision.Outcome == policy.OutcomeVerified {
			conflict, err := o.reserveSubject(ctx, s)
			if err != nil {
				return Step{}, err
			}
			if conflict != nil {
				return Step{}, fsm.PreconditionFailed(ReasonDuplicateBlock,
					"another identity block holds this person (%s); the session cannot be verified", conflict.Kind)
			}
		}
		if _, err := o.Decisions.Record(ctx, policy.RecordRequest{
			TenantID: s.tenantID, InstitutionID: s.institutionID, SessionID: s.id, Decision: decision,
			Actor:      applier.Actor{Kind: fsm.ActorReviewer, ID: req.ReviewerID},
			Supersedes: &standing.DecisionID, CommandID: req.CommandID,
		}); err != nil {
			return Step{}, err
		}
	}
	return o.Advance(ctx, s.tenantID, s.id)
}

// RequestCheck runs a check again while a session is under review — the new
// evidence a re-score rests on. It is the next attempt on the same subject,
// inside the attempt cap, and its evidence supersedes the earlier attempt's.
func (o *Orchestrator) RequestCheck(ctx context.Context, tenantID, sessionID uuid.UUID, t verification.EvidenceType, subject, commandID string) error {
	s, err := o.load(ctx, o.DB, tenantID, sessionID)
	if err != nil {
		return err
	}
	// The two states that are waiting for somebody to supply something: a
	// reviewer attaching evidence, or a customer answering a step-up. Anywhere
	// else, a new check would be running a stage the session has already left.
	if s.state != verification.StateManualReview && s.state != verification.StateStepUpRequired {
		return fsm.Conflict("session %s is %s; checks are requested again only while it waits for more evidence",
			s.id, s.state)
	}
	_, err = o.Checks.Rerun(ctx, verification.RerunRequest{
		TenantID: s.tenantID, InstitutionID: s.institutionID, SessionID: s.id,
		CheckType: t, SubjectRef: subject, CommandID: commandID,
	})
	return err
}

// somethingNewSince is the guard both ways back into scoring share (P2.5).
//
// Scoring again needs new evidence, so that neither a reviewer nor an
// institution can re-roll the same evidence until the engine returns a number
// they prefer.
//
// A result that ERRORED because the *engine* failed is the exception: §27.5's
// recovery for F6 is to fix the engine and score again. Requiring new evidence
// there would mean a broken engine permanently denied a session its automated
// decision, for something the customer did not do. An ERRORED result whose
// reason is the input's own fault — a missing feature — is not exempt: that one
// does need new evidence.
func somethingNewSince(sessionID uuid.UUID) func(context.Context, pgx.Tx, applier.Snapshot[verification.State]) error {
	return func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[verification.State]) error {
		var fresh bool
		if err := tx.QueryRow(ctx, `
			SELECT coalesce((SELECT state = 'ERRORED' AND reason_codes && $2
			                   FROM score_results
			                  WHERE session_id = $1 AND state <> 'SUPERSEDED'), false)
			    OR EXISTS (
			  SELECT 1 FROM evidence e
			   WHERE e.session_id = $1 AND e.state = 'ACTIVE'
			     AND e.recorded_at > (SELECT generated_at FROM score_results
			                           WHERE session_id = $1 AND state <> 'SUPERSEDED'))`,
			sessionID, scoring.EngineFaultReasons()).Scan(&fresh); err != nil {
			return fmt.Errorf("onboarding: look for new evidence: %w", err)
		}
		if !fresh {
			return fsm.PreconditionFailed(ReasonNoNewEvidence, "nothing has been recorded since the current score")
		}
		return nil
	}
}

// submitStepUp sends a session back to scoring once the customer has supplied
// what the policy asked for.
//
// It is driven by the platform rather than called by the institution. The
// institution asks for the check it wants run again and is done; the evidence
// arrives when the provider answers, which may be minutes later, and making the
// institution poll for a moment the platform can see for itself would be asking
// it to do the platform's waiting.
//
// It takes the same guard as a re-score, which is also what decides whether
// there is anything to do yet: nothing new means the customer has not answered,
// and the session goes on waiting for them.
func (o *Orchestrator) submitStepUp(ctx context.Context, s session, commandID string) (Step, error) {
	var to verification.State
	err := o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, sessionLock(s)); err != nil {
			return err
		}
		res, err := applier.ApplyIn(ctx, u, applier.Change[verification.State]{
			Machine: verification.Machine, Table: "verification_sessions", IDColumn: "session_id",
			ID: s.id, TenantID: s.tenantID, InstitutionID: &s.institutionID,
			Guard: somethingNewSince(s.id),
			Command: applier.Command{
				Trigger:   verification.TriggerStepUpSubmitted,
				Actor:     o.service(),
				CommandID: commandID, PolicyVersion: s.planVersion,
			},
		})
		to = res.To
		return err
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: to}, nil
}

// RequestRescore sends a reviewed session back to scoring.
//
// It needs new evidence since the current score, so that a reviewer cannot
// re-roll the same evidence until the engine returns a number they prefer.
//
// A result that ERRORED because the *engine* failed is the exception: §27.5's
// recovery for F6 is to fix the engine and score again. Requiring new evidence
// there would mean a broken engine permanently denied a session its automated
// decision, for something the customer did not do.
//
// An ERRORED result whose reason is the input's own fault — a missing feature —
// is not exempt: that one does need new evidence, and without the distinction a
// reviewer could re-roll an incomplete session until it scored.
func (o *Orchestrator) RequestRescore(ctx context.Context, tenantID, sessionID uuid.UUID, reviewerID, commandID string) (Step, error) {
	s, err := o.load(ctx, o.DB, tenantID, sessionID)
	if err != nil {
		return Step{}, err
	}
	var to verification.State
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, sessionLock(s)); err != nil {
			return err
		}
		res, err := applier.ApplyIn(ctx, u, applier.Change[verification.State]{
			Machine: verification.Machine, Table: "verification_sessions", IDColumn: "session_id",
			ID: s.id, TenantID: s.tenantID, InstitutionID: &s.institutionID,
			// Back in scoring the review deadline no longer applies; a new one is
			// set if the re-score routes to review again.
			Columns: map[string]any{"review_due_at": nil},
			Guard:   somethingNewSince(s.id),
			Command: applier.Command{
				Trigger: verification.TriggerRescore, Actor: applier.Actor{Kind: fsm.ActorReviewer, ID: reviewerID},
				CommandID: commandID, PolicyVersion: s.planVersion,
			},
		})
		to = res.To
		return err
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: to}, nil
}

// ---------------------------------------------------------------- endings

// Expire ends a session past its TTL, or a review past its SLA.
func (o *Orchestrator) Expire(ctx context.Context, tenantID, sessionID uuid.UUID) (Step, error) {
	s, err := o.load(ctx, o.DB, tenantID, sessionID)
	if err != nil {
		return Step{}, err
	}
	var due bool
	column := "expires_at"
	if s.state == verification.StateManualReview {
		column = "review_due_at"
	}
	if err := o.DB.QueryRow(ctx, `SELECT coalesce(now() > `+column+`, false) FROM verification_sessions WHERE session_id = $1`, s.id).Scan(&due); err != nil {
		return Step{}, fmt.Errorf("onboarding: read deadline: %w", err)
	}
	if !due {
		return Step{}, fsm.PreconditionFailed(ReasonNotExpired, "session %s has not passed its %s", s.id, column)
	}
	return o.end(ctx, s, verification.TriggerExpire, o.service())
}

// Cancel ends a session before its decision, at the institution's request.
func (o *Orchestrator) Cancel(ctx context.Context, tenantID, sessionID uuid.UUID, principal string) (Step, error) {
	s, err := o.load(ctx, o.DB, tenantID, sessionID)
	if err != nil {
		return Step{}, err
	}
	return o.end(ctx, s, verification.TriggerCancel, applier.Actor{Kind: fsm.ActorInstitution, ID: principal})
}

func (o *Orchestrator) end(ctx context.Context, s session, trigger fsm.Trigger, actor applier.Actor) (Step, error) {
	if _, err := verification.Machine.Find(s.state, trigger); err != nil {
		return Step{}, err
	}
	if err := o.discardBlock(ctx, s); err != nil {
		return Step{}, err
	}
	outstanding, err := verification.OutstandingChecks(ctx, o.DB, s.tenantID, s.id)
	if err != nil {
		return Step{}, err
	}
	cmd := step(s, string(trigger))
	var to verification.State
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := []applier.LockRef{sessionLock(s)}
		for _, c := range outstanding {
			refs = append(refs, verification.CheckLockRef(c))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		res, err := o.move(ctx, u, s, trigger, actor, cmd, nil, nil)
		if err != nil || res.Replayed {
			to = res.To
			return err
		}
		to = res.To
		for _, c := range outstanding {
			if err := o.Checks.CancelIn(ctx, u, c, cmd); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: to}, nil
}

// ---------------------------------------------------------------- claims

// identityPrecedence orders document types for choosing the primary document.
var identityPrecedence = []string{"PASSPORT", "DRIVING_LICENCE", "VOTER_ID", "AADHAAR_DERIVED", "PAN"}

type verifiedDocument struct {
	id       uuid.UUID
	docType  string
	issuer   string
	masked   string
	claims   ovd.Claims
	priority int
}

// claims assembles a block's claims from the session's verified documents.
// Document numbers are read decrypted for the lookup index only; the claims
// keep the masked form.
func (o *Orchestrator) claims(ctx context.Context, s session) (identityblock.Claims, identityblock.LookupSubject, []uuid.UUID, error) {
	docs, err := verifiedDocuments(ctx, o.DB, o.Records, o.cfg.ActorID, s.tenantID, s.institutionID, s.id)
	if err != nil {
		return identityblock.Claims{}, identityblock.LookupSubject{}, nil, err
	}
	if len(docs) == 0 {
		return identityblock.Claims{}, identityblock.LookupSubject{}, nil, errors.New("onboarding: no verified document to build the block from")
	}
	claims, lookup, ids := sessionClaims(docs)
	return claims, lookup, ids, nil
}

// sessionClaims builds the claims a session's block would hold, and the
// subject its lookup index is computed over, from its verified documents. The
// duplicate check and activation both use it, so what is reserved is what is
// activated.
func sessionClaims(docs []verifiedDocument) (identityblock.Claims, identityblock.LookupSubject, []uuid.UUID) {
	primary := docs[0]
	claims := identityblock.Claims{SubjectToken: primary.claims.SubjectToken}
	var ids []uuid.UUID
	for _, d := range docs {
		claims.OVDReferences = append(claims.OVDReferences, identityblock.OVDReference{
			OVDID: d.id, DocumentType: d.docType, NumberMasked: d.masked, IssuingAuthority: d.issuer,
			ExpiresOn: d.claims.ExpiresOn, Primary: d.id == primary.id,
		})
		ids = append(ids, d.id)
	}
	lookup := identityblock.LookupSubject{
		SubjectToken: primary.claims.SubjectToken, PrimaryDocumentType: primary.docType,
		PrimaryDocumentNumber: primary.claims.DocumentNumber,
	}
	return claims, lookup, ids
}

func verifiedDocuments(ctx context.Context, db DB, records *ovd.Records, principal string, tenantID, institutionID, sessionID uuid.UUID) ([]verifiedDocument, error) {
	rows, err := db.Query(ctx, `
		SELECT ovd_id, document_type, coalesce(document_issuer_id, ''), coalesce(document_number_masked, '')
		  FROM ovd_records
		 WHERE tenant_id = $1 AND session_id = $2 AND state IN ('VERIFIED', 'INCONCLUSIVE')
		 ORDER BY ovd_id`, tenantID, sessionID)
	if err != nil {
		return nil, fmt.Errorf("onboarding: list verified documents: %w", err)
	}
	var docs []verifiedDocument
	for rows.Next() {
		var d verifiedDocument
		if err := rows.Scan(&d.id, &d.docType, &d.issuer, &d.masked); err != nil {
			rows.Close()
			return nil, err
		}
		d.priority = len(identityPrecedence)
		for i, t := range identityPrecedence {
			if t == d.docType {
				d.priority = i
			}
		}
		docs = append(docs, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range docs {
		c, err := records.ReadClaims(ctx, tenantID, docs[i].id, serviceAuthz(principal, institutionID, sessionID))
		if err != nil {
			return nil, err
		}
		docs[i].claims = c
	}
	// Primary first: the highest-precedence identity document, then by id.
	for i := 1; i < len(docs); i++ {
		for j := i; j > 0 && (docs[j].priority < docs[j-1].priority ||
			(docs[j].priority == docs[j-1].priority && docs[j].id.String() < docs[j-1].id.String())); j-- {
			docs[j], docs[j-1] = docs[j-1], docs[j]
		}
	}
	return docs, nil
}

// enroll enrolls the holder's biometric reference from the session's live
// capture when the holder consented to it (04 §16; 10 §30.10): the capture
// whose liveness and identity match both passed at initial KYC. It runs before
// the block activates, and the activation activates the reference with it.
//
// Enrollment is the holder's option, not a condition of onboarding. Without
// consent, an extractor, or a template the capture yields (ErrNoTemplate, or a
// quality below the minimum), the block activates with no reference, and its
// credentials cannot be presented. An extractor that cannot be reached is an
// error, so the step is retried rather than the option silently lost.
func (o *Orchestrator) enroll(ctx context.Context, s session) error {
	// Called only for an initial session; a reference is admitted at no other.
	if o.References == nil || o.Templates == nil {
		return nil
	}
	var consentID uuid.UUID
	err := o.DB.QueryRow(ctx, `
		SELECT consent_id FROM consents
		 WHERE tenant_id = $1 AND session_id = $2 AND consent_type = 'BIOMETRIC_REUSE_ENROLLMENT'
		   AND state = 'GRANTED' AND valid_until > now()`, s.tenantID, s.id).Scan(&consentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("onboarding: read the enrollment consent: %w", err)
	}
	var (
		captureID, livenessID, matchID uuid.UUID
		subject                        string
	)
	err = o.DB.QueryRow(ctx, `
		SELECT l.capture_id, l.evidence_id, m.evidence_id, c.subject_ref
		  FROM evidence l
		  JOIN evidence m ON m.session_id = l.session_id AND m.capture_id = l.capture_id AND m.evidence_type = 'IDENTITY_MATCH'
		                 AND m.result = 'PASS' AND m.state = 'ACTIVE' AND m.context = 'INITIAL_KYC'
		  JOIN verification_checks c ON c.check_id = l.check_id
		 WHERE l.tenant_id = $1 AND l.session_id = $2 AND l.evidence_type = 'LIVENESS' AND l.result = 'PASS'
		   AND l.state = 'ACTIVE' AND l.context = 'INITIAL_KYC' AND l.capture_id IS NOT NULL
		 ORDER BY l.observed_at DESC LIMIT 1`, s.tenantID, s.id).Scan(&captureID, &livenessID, &matchID, &subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("onboarding: read the verified capture: %w", err)
	}
	tmpl, err := o.Templates.Extract(ctx, subject)
	if errors.Is(err, biometricref.ErrNoTemplate) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("onboarding: extract the enrollment template: %w", err)
	}
	_, err = o.References.Enroll(ctx, biometricref.EnrollRequest{
		TenantID: s.tenantID, InstitutionID: s.institutionID, SessionID: s.id, ConsentID: consentID,
		CaptureID: captureID, LivenessEvidenceID: livenessID, MatchEvidenceID: matchID,
		Source: biometricref.SourceLiveCapture, Template: tmpl.Bytes, TemplateFormat: tmpl.Format, QualityPPM: tmpl.QualityPPM,
		ExtractorModelID: tmpl.ModelID, ExtractorModelVersion: tmpl.ModelVersion, ProviderClass: tmpl.ProviderClass,
		CommandID: once(s, "enroll-reference"),
	})
	if fsm.IsCode(err, fsm.CodePreconditionFailed) {
		// Below the quality minimum, or no longer admissible: no reference.
		return nil
	}
	return err
}
