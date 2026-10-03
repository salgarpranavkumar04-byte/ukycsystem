package onboarding

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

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

// Step reports what one Advance did.
type Step struct {
	From verification.State
	To   verification.State
	// Waiting names what the session is waiting for when nothing moved.
	Waiting string
}

// Moved reports whether the session changed state.
func (s Step) Moved() bool { return s.From != s.To }

// What a session can be waiting for.
const (
	WaitingForDocument = "DOCUMENT"
	WaitingForChecks   = "CHECKS"
	WaitingForCapture  = "CAPTURE"
	WaitingForReviewer = "REVIEWER"
	// WaitingForStepUp is waiting on the customer, not on staff (P2.5). It is
	// reported separately from REVIEWER so a queue of customers is never
	// mistaken for a backlog of work nobody is doing.
	WaitingForStepUp = "STEP_UP"
	WaitingNothing   = "SESSION_ENDED"
	WaitingRaced     = "RACED"
)

// Stage check types.
var (
	documentChecks = []verification.EvidenceType{
		verification.EvidenceDocumentSourceSignature, verification.EvidenceDocumentIntegrity, verification.EvidenceDocumentExpiry,
	}
	livenessChecks = []verification.EvidenceType{verification.EvidenceLiveness}
	identityChecks = []verification.EvidenceType{
		verification.EvidenceIdentityMatch, verification.EvidenceBiometricAuth,
		verification.EvidenceDuplicateCheck, verification.EvidenceSanctionsScreening,
	}
)

// Advance moves a session one step, or reports what it is waiting for.
//
// It is safe to call at any time and from any number of workers: each step is
// guarded by the session's state and version, a step another run finished is a
// replay, and a step another run is finishing comes back as Waiting RACED.
func (o *Orchestrator) Advance(ctx context.Context, tenantID, sessionID uuid.UUID) (Step, error) {
	s, err := o.load(ctx, o.DB, tenantID, sessionID)
	if err != nil {
		return Step{}, err
	}
	step, err := o.advance(ctx, s)
	if raced(err) {
		return Step{From: s.state, To: s.state, Waiting: WaitingRaced}, nil
	}
	return step, err
}

func (o *Orchestrator) advance(ctx context.Context, s session) (Step, error) {
	stay := func(why string) (Step, error) { return Step{From: s.state, To: s.state, Waiting: why}, nil }

	switch s.state {
	case verification.StateCreated:
		if s.sessionType == gates.SessionReuse {
			return o.startReuseStage(ctx, s)
		}
		return o.startDocumentStage(ctx, s)
	case verification.StateDocumentPending:
		return o.settleStage(ctx, s, documentChecks, verification.TriggerDocumentDone)
	case verification.StateDocumentVerified:
		return stay(WaitingForCapture)
	case verification.StateLivenessPending:
		return o.settleStage(ctx, s, livenessChecks, verification.TriggerLivenessDone)
	case verification.StateLivenessVerified:
		return o.startIdentityStage(ctx, s)
	case verification.StateIdentityPending:
		return o.settleStage(ctx, s, identityChecks, verification.TriggerIdentityDone)
	case verification.StateReuseEvidencePending:
		return o.settleStage(ctx, s, reuseChecks, verification.TriggerReuseDone)
	case verification.StateIdentityVerified, verification.StateReuseEvidenceVerified:
		return o.simple(ctx, s, verification.TriggerStartScoring, o.service())
	case verification.StateScoring:
		return o.scoreAndDecide(ctx, s)
	case verification.StateDecisionMade:
		return o.applyDecision(ctx, s)
	case verification.StateManualReview:
		return o.finishReview(ctx, s)
	case verification.StateStepUpRequired:
		// The customer's answer arrives as ordinary evidence, through whatever
		// check the institution asked to run again. When it has, the platform
		// scores again; until then the session waits for them.
		//
		// The guard inside submitStepUp is what tells the two apart, so there
		// is one definition of "something new" rather than a second copy here
		// that could disagree with it.
		step, err := o.submitStepUp(ctx, s, step(s, string(verification.TriggerStepUpSubmitted)))
		if fsm.IsCode(err, fsm.CodePreconditionFailed) {
			return stay(WaitingForStepUp)
		}
		return step, err
	}
	return stay(WaitingNothing)
}

// simple applies one transition with nothing else in the unit.
func (o *Orchestrator) simple(ctx context.Context, s session, trigger fsm.Trigger, actor applier.Actor) (Step, error) {
	var to verification.State
	err := o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, sessionLock(s)); err != nil {
			return err
		}
		res, err := o.move(ctx, u, s, trigger, actor, step(s, string(trigger)), nil, nil)
		to = res.To
		return err
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: to}, nil
}

// reserveSubject holds the session's person for its block before anything is
// decided (§7.2, "Subject reservation"). The duplicate check normally reserved
// already, and this is then a read. It runs again here because a policy may
// not run that check, or may accept it UNKNOWN, and a VERIFIED decision must
// only ever be recorded while the reservation is held: otherwise activation can
// meet another block for the same person, and a VERIFIED decision is never
// superseded (§30.19). A refresh holds its own block already.
func (o *Orchestrator) reserveSubject(ctx context.Context, s session) (*identityblock.Conflict, error) {
	if s.blockID == nil {
		return nil, nil
	}
	var (
		claims identityblock.Claims
		lookup identityblock.LookupSubject
		err    error
	)
	switch {
	case s.sessionType == gates.SessionReuse:
		// The person is the one the delivery is about. A LINK_ONLY session
		// reserves nothing: it names a block this institution already holds,
		// and whose person it reserved when it onboarded them itself.
		if o.Reuse == nil {
			return nil, errors.New("onboarding: a reuse session needs the reuse effects")
		}
		var linkOnly bool
		claims, lookup, linkOnly, err = o.Reuse.Subject(ctx, reuse.Request{TenantID: s.tenantID,
			InstitutionID: s.institutionID, SessionID: s.id, BlockID: *s.blockID, CommandID: reserveCommand(s.id)})
		if err != nil || linkOnly {
			return nil, err
		}
	case s.subtype != "INITIAL":
		return nil, nil
	default:
		claims, lookup, _, err = o.claims(ctx, s)
	}
	if err != nil {
		return nil, err
	}
	return o.Blocks.Reserve(ctx, identityblock.ReserveRequest{
		TenantID: s.tenantID, InstitutionID: s.institutionID, BlockID: *s.blockID,
		Lookup: lookup, Claims: claims, CommandID: reserveCommand(s.id),
	})
}

// ---------------------------------------------------------------- documents

type document struct {
	id    uuid.UUID
	state ovd.State
}

func (o *Orchestrator) documents(ctx context.Context, s session, states ...ovd.State) ([]document, error) {
	names := make([]string, len(states))
	for i, st := range states {
		names[i] = string(st)
	}
	rows, err := o.DB.Query(ctx, `
		SELECT ovd_id, state FROM ovd_records
		 WHERE tenant_id = $1 AND session_id = $2 AND state = ANY($3)
		 ORDER BY ovd_id`, s.tenantID, s.id, names)
	if err != nil {
		return nil, fmt.Errorf("onboarding: list documents: %w", err)
	}
	defer rows.Close()
	var out []document
	for rows.Next() {
		var d document
		var state string
		if err := rows.Scan(&d.id, &state); err != nil {
			return nil, err
		}
		d.state = ovd.State(state)
		out = append(out, d)
	}
	return out, rows.Err()
}

// startDocumentStage puts every received document into verification and
// schedules the document checks the policy requires for each.
func (o *Orchestrator) startDocumentStage(ctx context.Context, s session) (Step, error) {
	_, pctx, err := o.policyContext(s)
	if err != nil {
		return Step{}, err
	}
	docs, err := o.documents(ctx, s, ovd.StateReceived, ovd.StateVerifying)
	if err != nil {
		return Step{}, err
	}
	if len(docs) == 0 {
		return Step{From: s.state, To: s.state, Waiting: WaitingForDocument}, nil
	}
	for _, d := range docs {
		if d.state == ovd.StateReceived {
			if err := o.Records.StartVerification(ctx, s.tenantID, d.id, once(s, "verify-document:"+d.id.String())); err != nil {
				return Step{}, err
			}
		}
		for _, t := range documentChecks {
			if err := o.schedule(ctx, s, pctx, t, d.id.String()); err != nil {
				return Step{}, err
			}
		}
	}
	return o.simple(ctx, s, verification.TriggerStartDocument, o.service())
}

// SubmitCapture starts the liveness stage for a capture. The subject names the
// capture as the liveness provider knows it.
func (o *Orchestrator) SubmitCapture(ctx context.Context, tenantID, sessionID uuid.UUID, captureSubject string) (Step, error) {
	if strings.TrimSpace(captureSubject) == "" {
		return Step{}, errors.New("onboarding: a capture needs a subject reference")
	}
	s, err := o.load(ctx, o.DB, tenantID, sessionID)
	if err != nil {
		return Step{}, err
	}
	if s.state != verification.StateDocumentVerified {
		return Step{}, fsm.PreconditionFailed("NOT_AWAITING_CAPTURE", "session %s is %s, not waiting for a capture", sessionID, s.state)
	}
	_, pctx, err := o.policyContext(s)
	if err != nil {
		return Step{}, err
	}
	if err := o.schedule(ctx, s, pctx, verification.EvidenceLiveness, captureSubject); err != nil {
		return Step{}, err
	}
	step, err := o.simple(ctx, s, verification.TriggerStartLiveness, o.service())
	if raced(err) {
		return Step{From: s.state, To: s.state, Waiting: WaitingRaced}, nil
	}
	return step, err
}

// startIdentityStage schedules the identity checks the policy runs: match on
// the liveness capture, and whichever of biometric authentication, duplicate
// detection and screening the policy requires or allows.
func (o *Orchestrator) startIdentityStage(ctx context.Context, s session) (Step, error) {
	_, pctx, err := o.policyContext(s)
	if err != nil {
		return Step{}, err
	}
	var capture string
	if err := o.DB.QueryRow(ctx, `
		SELECT subject_ref FROM verification_checks
		 WHERE tenant_id = $1 AND session_id = $2 AND check_type = 'LIVENESS'
		 ORDER BY attempt_no DESC, check_id DESC LIMIT 1`, s.tenantID, s.id).Scan(&capture); err != nil {
		return Step{}, fmt.Errorf("onboarding: read the liveness capture: %w", err)
	}
	for _, t := range identityChecks {
		if !slices.Contains(pctx.RequiredChecks, t) && !slices.Contains(pctx.OptionalChecks, t) {
			continue
		}
		subject := capture
		if t == verification.EvidenceDuplicateCheck {
			subject = s.id.String()
		}
		if err := o.schedule(ctx, s, pctx, t, subject); err != nil {
			return Step{}, err
		}
	}
	return o.simple(ctx, s, verification.TriggerStartIdentity, o.service())
}

func (o *Orchestrator) schedule(ctx context.Context, s session, pctx *policy.Context, t verification.EvidenceType, subject string) error {
	provider, ok := o.cfg.Routes[t]
	if !ok {
		return fsm.PreconditionFailed(ReasonNoRoute, "no provider is configured for %s checks", t)
	}
	_, err := o.Checks.Schedule(ctx, verification.ScheduleRequest{
		TenantID: s.tenantID, InstitutionID: s.institutionID, SessionID: s.id,
		CheckType: t, SubjectRef: subject, ProviderID: provider, AttemptCap: pctx.AttemptCap(t),
		CommandID: once(s, "schedule:"+string(t)+":"+subject),
	})
	return err
}

// ---------------------------------------------------------------- stages

// settleStage ends a pending stage: at once if a hard gate failed, otherwise
// when none of the stage's checks is still outstanding.
func (o *Orchestrator) settleStage(ctx context.Context, s session, types []verification.EvidenceType, done fsm.Trigger) (Step, error) {
	in, err := gates.Load(ctx, o.DB, s.tenantID, s.id, o.cfg.Env)
	if err != nil {
		return Step{}, err
	}
	verdict, err := gates.Evaluate(in)
	if err != nil {
		return Step{}, err
	}
	if verdict.Failed() {
		return o.hardGateFailed(ctx, s, in, verdict)
	}

	outstanding, err := o.outstanding(ctx, s, types)
	if err != nil {
		return Step{}, err
	}
	if outstanding > 0 {
		return Step{From: s.state, To: s.state, Waiting: WaitingForChecks}, nil
	}
	if done == verification.TriggerDocumentDone {
		if err := o.settleDocuments(ctx, s, in); err != nil {
			return Step{}, err
		}
	}
	return o.simple(ctx, s, done, o.service())
}

func (o *Orchestrator) outstanding(ctx context.Context, s session, types []verification.EvidenceType) (int, error) {
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = string(t)
	}
	var n int
	err := o.DB.QueryRow(ctx, `
		SELECT count(*) FROM verification_checks
		 WHERE tenant_id = $1 AND session_id = $2 AND check_type = ANY($3) AND state IN ('REQUESTED', 'IN_PROGRESS')`,
		s.tenantID, s.id, names).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("onboarding: count outstanding checks: %w", err)
	}
	return n, nil
}

// settleDocuments records each document's verification outcome: REJECTED if
// any of its checks failed (possible for a supporting document, which no gate
// covers), VERIFIED if all passed, INCONCLUSIVE otherwise.
func (o *Orchestrator) settleDocuments(ctx context.Context, s session, in gates.Input) error {
	docs, err := o.documents(ctx, s, ovd.StateVerifying)
	if err != nil {
		return err
	}
	for _, d := range docs {
		passed, failed := 0, false
		for _, t := range documentChecks {
			for _, e := range in.Evidence {
				if e.Type != t || e.SubjectRef != d.id.String() {
					continue
				}
				switch e.Result {
				case verification.ResultPass:
					passed++
				case verification.ResultFail:
					failed = true
				}
			}
		}
		cmd := once(s, "settle-document:"+d.id.String())
		switch {
		case failed:
			err = o.Records.MarkRejected(ctx, s.tenantID, d.id, cmd)
		case passed == len(documentChecks):
			err = o.Records.MarkVerified(ctx, s.tenantID, d.id, cmd)
		default:
			err = o.Records.MarkInconclusive(ctx, s.tenantID, d.id, cmd)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- decisions

// hardGateFailed ends a session at the gate that failed, in one unit: its
// outstanding checks cancelled, a NOT_SCORED result, a REJECTED decision.
// The engine is not called; scoring.Compute guarantees that for a failed gate.
func (o *Orchestrator) hardGateFailed(ctx context.Context, s session, in gates.Input, verdict gates.Results) (Step, error) {
	pol, pctx, err := o.policyContext(s)
	if err != nil {
		return Step{}, err
	}
	computed, err := o.Scorer.Compute(ctx, in, verdict, s.institutionID, s.id, pctx.ModelVersion)
	if err != nil {
		return Step{}, err
	}
	outstanding, err := verification.OutstandingChecks(ctx, o.DB, s.tenantID, s.id)
	if err != nil {
		return Step{}, err
	}

	base := step(s, string(verification.TriggerHardGateFailed))
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := []applier.LockRef{sessionLock(s)}
		for _, c := range outstanding {
			refs = append(refs, verification.CheckLockRef(c))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		res, err := o.move(ctx, u, s, verification.TriggerHardGateFailed, o.service(), base, nil, nil,
			verdict.ReasonCodes(verification.ResultFail)...)
		if err != nil || res.Replayed {
			return err
		}
		for _, c := range outstanding {
			if err := o.Checks.CancelIn(ctx, u, c, base); err != nil {
				return err
			}
		}
		// A failed gate is REJECTED whatever else is true; nothing is reserved.
		return o.recordScoreAndDecision(ctx, u, s, pol, in, verdict, computed, nil, base, nil, nil)
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: verification.StateDecisionMade}, nil
}

// scoreAndDecide scores the session and decides, in one unit with the session
// transition. After a review's re-score it supersedes the score and the
// MANUAL_REVIEW decision it replaces.
func (o *Orchestrator) scoreAndDecide(ctx context.Context, s session) (Step, error) {
	pol, pctx, err := o.policyContext(s)
	if err != nil {
		return Step{}, err
	}
	in, err := gates.Load(ctx, o.DB, s.tenantID, s.id, o.cfg.Env)
	if err != nil {
		return Step{}, err
	}
	verdict, err := gates.Evaluate(in)
	if err != nil {
		return Step{}, err
	}
	computed, err := o.Scorer.Compute(ctx, in, verdict, s.institutionID, s.id, pctx.ModelVersion)
	if err != nil {
		return Step{}, err
	}
	conflict, err := o.reserveSubject(ctx, s)
	if err != nil {
		return Step{}, err
	}

	var priorScore, priorDecision *uuid.UUID
	if current, err := scoring.Current(ctx, o.DB, s.tenantID, s.id); err == nil {
		priorScore = &current.ScoreResultID
	} else if !fsm.IsCode(err, fsm.CodeNotFound) {
		return Step{}, err
	}
	if standing, err := policy.Current(ctx, o.DB, s.tenantID, s.id); err == nil {
		priorDecision = &standing.DecisionID
	} else if !fsm.IsCode(err, fsm.CodeNotFound) {
		return Step{}, err
	}

	base := step(s, string(verification.TriggerRecordDecision))
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := []applier.LockRef{sessionLock(s)}
		if priorScore != nil {
			refs = append(refs, scoring.LockRef(s.tenantID, *priorScore))
		}
		if priorDecision != nil {
			refs = append(refs, policy.LockRef(s.tenantID, *priorDecision))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		res, err := o.move(ctx, u, s, verification.TriggerRecordDecision, o.service(), base, nil, nil)
		if err != nil || res.Replayed {
			return err
		}
		return o.recordScoreAndDecision(ctx, u, s, pol, in, verdict, computed, conflict, base, priorScore, priorDecision)
	})
	if err != nil {
		return Step{}, err
	}
	return Step{From: s.state, To: verification.StateDecisionMade}, nil
}

func (o *Orchestrator) recordScoreAndDecision(ctx context.Context, u *applier.Unit, s session, pol *policy.Policy,
	in gates.Input, verdict gates.Results, computed scoring.Computed, conflict *identityblock.Conflict, base string,
	priorScore, priorDecision *uuid.UUID) error {
	recorded, err := o.Scorer.RecordIn(ctx, u, scoring.RecordRequest{
		TenantID: s.tenantID, InstitutionID: s.institutionID, SessionID: s.id,
		Computed: computed, Supersedes: priorScore, CommandID: base + ":score",
	})
	if err != nil {
		return err
	}
	input := policy.Input{
		SessionType: s.sessionType, Subtype: s.subtype, Gates: verdict, Evidence: in.Evidence,
		Score: &policy.ScoreRef{ID: recorded.ScoreResultID, Status: recorded.Status, Score: computed.Result.Score},
	}
	if conflict != nil {
		input.SubjectConflict = string(conflict.Kind)
	}
	decision, err := pol.Decide(input)
	if err != nil {
		return err
	}
	_, err = o.Decisions.RecordIn(ctx, u, policy.RecordRequest{
		TenantID: s.tenantID, InstitutionID: s.institutionID, SessionID: s.id,
		Decision: decision, Actor: o.service(), Supersedes: priorDecision, CommandID: base + ":decision",
	})
	return err
}
