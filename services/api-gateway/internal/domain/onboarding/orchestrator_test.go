package onboarding_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

func TestAPassingSessionEndsVerifiedWithAnActiveEncryptedBlock(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	c := e.toCapture(t, p)
	e.submit(t, c.SessionID, p.capture())

	step := e.drive(t, c.SessionID)
	if step.To != verification.StateVerified || step.Waiting != onboarding.WaitingNothing {
		t.Fatalf("the session ended %s waiting for %q", step.To, step.Waiting)
	}

	block, err := identityblock.Load(context.Background(), e.pool, e.tenantID, c.BlockID)
	must(t, err)
	if block.State != identityblock.StateActive || block.CurrentVersionNo != 1 {
		t.Fatalf("block %s at version %d", block.State, block.CurrentVersionNo)
	}
	claims, err := e.blocks.ReadClaims(context.Background(), e.tenantID, c.BlockID, 1, keyprovider.DecryptAuthorization{
		Principal: "svc_orchestrator", PrincipalKind: keyprovider.KindService, InstitutionID: e.instID.String(),
		PurposeOfUse: keyprovider.UseVerificationProcessing, BasisRef: c.SessionID.String(),
	})
	must(t, err)
	if claims.SubjectToken != p.token || len(claims.OVDReferences) != 1 || !claims.OVDReferences[0].Primary ||
		claims.OVDReferences[0].NumberMasked != p.number[len(p.number)-4:] {
		t.Fatalf("block claims %+v", claims)
	}

	decision, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if decision.Decision.Outcome != policy.OutcomeVerified || decision.Decision.Rule != policy.RuleOtherwise {
		t.Fatalf("decision %s by %s", decision.Decision.Outcome, decision.Decision.Rule)
	}
	score, err := scoring.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if score.Result.Status != scoring.StatusGenerated || *decision.Decision.ScoreResultID != score.ScoreResultID {
		t.Fatalf("score %s, decision rests on %v", score.Result.Status, decision.Decision.ScoreResultID)
	}

	if n := e.count(t, `SELECT count(*) FROM evidence WHERE session_id = $1 AND state <> 'CONSUMED'`, c.SessionID); n != 0 {
		t.Fatalf("%d evidence records were not consumed by the decision", n)
	}
	if n := e.count(t, `SELECT count(*) FROM evidence WHERE session_id = $1 AND consumed_by = $2`, c.SessionID, decision.DecisionID); n == 0 {
		t.Fatal("no evidence names the decision that consumed it")
	}
	if n := e.count(t, `SELECT count(*) FROM ovd_records WHERE session_id = $1 AND state = 'VERIFIED'`, c.SessionID); n != 1 {
		t.Fatalf("%d verified documents, want 1", n)
	}
	if n := e.count(t, `SELECT count(*) FROM raw_document_materials WHERE session_id = $1 AND state = 'RETAINED'`, c.SessionID); n != 1 {
		t.Fatalf("%d retained materials, want 1", n)
	}
	if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}

	// Advancing a finished session does nothing.
	again, err := e.orch.Advance(context.Background(), e.tenantID, c.SessionID)
	if err != nil || again.Moved() || again.Waiting != onboarding.WaitingNothing {
		t.Fatalf("advancing a verified session: %+v %v", again, err)
	}
}

// P1.3/S2: a failed hard gate ends the session where it stands.
func TestAHardGateFailureStopsTheSessionAtOnce(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	c := e.create(t, "INITIAL", nil)
	doc := e.receive(t, c.SessionID, p)
	e.script.set(verification.EvidenceDocumentSourceSignature, doc.String(), verification.ResultFail, "DOC_SIG_INVALID")

	if step, err := e.orch.Advance(context.Background(), e.tenantID, c.SessionID); err != nil || step.To != verification.StateDocumentPending {
		t.Fatalf("starting the document stage: %+v %v", step, err)
	}
	// Nothing has run: the stage waits for its checks.
	if step, err := e.orch.Advance(context.Background(), e.tenantID, c.SessionID); err != nil || step.Moved() || step.Waiting != onboarding.WaitingForChecks {
		t.Fatalf("advancing with every check outstanding: %+v %v", step, err)
	}
	// Only the signature check has run; integrity and expiry are outstanding.
	e.runOnly(t, c.SessionID, verification.EvidenceDocumentSourceSignature)
	step, err := e.orch.Advance(context.Background(), e.tenantID, c.SessionID)
	if err != nil || step.To != verification.StateDecisionMade {
		t.Fatalf("after a signature FAIL: %+v %v", step, err)
	}

	if n := e.count(t, `SELECT count(*) FROM verification_checks WHERE session_id = $1 AND state = 'CANCELLED'`, c.SessionID); n != 2 {
		t.Fatalf("%d checks cancelled, want the 2 outstanding", n)
	}
	score, err := scoring.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if score.Result.Status != scoring.StatusNotScored || e.engine.calls.Load() != 0 {
		t.Fatalf("score %s after %d engine calls", score.Result.Status, e.engine.calls.Load())
	}
	decision, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if decision.Decision.Outcome != policy.OutcomeRejected || !slices.Contains(decision.Decision.ReasonCodes, "DOC_SIG_INVALID") {
		t.Fatalf("decision %s %v", decision.Decision.Outcome, decision.Decision.ReasonCodes)
	}

	if final := e.drive(t, c.SessionID); final.To != verification.StateRejected {
		t.Fatalf("the session ended %s", final.To)
	}
	block, err := identityblock.Load(context.Background(), e.pool, e.tenantID, c.BlockID)
	must(t, err)
	if block.State != identityblock.StateDiscarded {
		t.Fatalf("the block is %s after rejection", block.State)
	}
	if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

// P1.3/S3: unresolved evidence goes to review, and review is bounded.
func TestUnknownEvidenceGoesToReviewAndAReviewerResolvesIt(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	c := e.toCapture(t, p)
	e.script.set(verification.EvidenceLiveness, "*", verification.ResultUnknown, verification.ReasonInconclusiveSignal)
	e.submit(t, c.SessionID, p.capture())

	step := e.drive(t, c.SessionID)
	if step.To != verification.StateManualReview || step.Waiting != onboarding.WaitingForReviewer {
		t.Fatalf("an UNKNOWN liveness left the session %s waiting for %q", step.To, step.Waiting)
	}
	if n := e.count(t, `SELECT count(*) FROM verification_sessions WHERE session_id = $1 AND review_due_at > now() + interval '71 hours'`, c.SessionID); n != 1 {
		t.Fatal("the review has no 72-hour SLA")
	}
	decision, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if decision.Decision.Rule != policy.RuleInsufficientEvidence {
		t.Fatalf("routed to review by %s", decision.Decision.Rule)
	}

	resolve := func(reviewer string, outcome policy.Outcome) (onboarding.Step, error) {
		return e.orch.ResolveReview(context.Background(), onboarding.ResolveRequest{
			TenantID: e.tenantID, SessionID: c.SessionID, ReviewerID: reviewer, Outcome: outcome,
			ReasonCodes: []string{"MANUAL_LIVENESS_REVIEW"}, CommandID: uuid.NewString(),
		})
	}
	if _, err := resolve("prin_channel", policy.OutcomeVerified); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("the session's creator resolved it under four eyes: %v", err)
	}
	step, err = resolve("rev_2", policy.OutcomeVerified)
	if err != nil || step.To != verification.StateVerified {
		t.Fatalf("resolution: %+v %v", step, err)
	}

	resolution, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if resolution.Decision.Type != policy.TypeManualReviewResolution || resolution.DecidedBy != "rev_2" ||
		resolution.Supersedes == nil || *resolution.Supersedes != decision.DecisionID {
		t.Fatalf("resolution %+v", resolution)
	}
	block, err := identityblock.Load(context.Background(), e.pool, e.tenantID, c.BlockID)
	must(t, err)
	if block.State != identityblock.StateActive {
		t.Fatalf("block %s after a VERIFIED resolution", block.State)
	}
	var actor string
	must(t, e.pool.QueryRow(context.Background(), `
		SELECT a.actor_id FROM audit_records a JOIN domain_events e ON e.event_id = a.event_id
		 WHERE e.aggregate_id = $1 AND a.audit_type = 'MANUAL_REVIEW_RESOLVED'`, c.SessionID).Scan(&actor))
	if actor != "rev_2" {
		t.Fatalf("the resolution is audited to %q", actor)
	}
}

func TestAReviewerCannotVerifyOverAGateThatFailedDuringReview(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	c := e.toCapture(t, p)
	capture := p.capture()
	e.script.set(verification.EvidenceLiveness, capture, verification.ResultUnknown, verification.ReasonInconclusiveSignal)
	e.submit(t, c.SessionID, capture)
	if step := e.drive(t, c.SessionID); step.To != verification.StateManualReview {
		t.Fatalf("the session is %s", step.To)
	}

	// The reviewer asks for liveness again, and this time it fails.
	e.script.set(verification.EvidenceLiveness, capture, verification.ResultFail, "LIVENESS_FAILED")
	must(t, e.orch.RequestCheck(context.Background(), e.tenantID, c.SessionID, verification.EvidenceLiveness, capture, uuid.NewString()))
	e.runOnly(t, c.SessionID, verification.EvidenceLiveness)

	_, err := e.orch.ResolveReview(context.Background(), onboarding.ResolveRequest{
		TenantID: e.tenantID, SessionID: c.SessionID, ReviewerID: "rev_2", Outcome: policy.OutcomeVerified,
		ReasonCodes: []string{"LOOKS_FINE"}, CommandID: uuid.NewString(),
	})
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) || !strings.Contains(err.Error(), policy.ReasonGateFailedCannotVerify) {
		t.Fatalf("verifying over a failed gate: %v", err)
	}
	step, err := e.orch.ResolveReview(context.Background(), onboarding.ResolveRequest{
		TenantID: e.tenantID, SessionID: c.SessionID, ReviewerID: "rev_2", Outcome: policy.OutcomeRejected,
		ReasonCodes: []string{"LIVENESS_FAILED_ON_RECHECK"}, CommandID: uuid.NewString(),
	})
	if err != nil || step.To != verification.StateRejected {
		t.Fatalf("rejecting: %+v %v", step, err)
	}
	block, err := identityblock.Load(context.Background(), e.pool, e.tenantID, c.BlockID)
	must(t, err)
	if block.State != identityblock.StateDiscarded {
		t.Fatalf("block %s after a rejection", block.State)
	}
}

func TestARescoreSupersedesTheScoreAndTheReviewDecision(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	c := e.toCapture(t, p)
	capture := p.capture()
	e.script.set(verification.EvidenceLiveness, capture, verification.ResultUnknown, verification.ReasonInconclusiveSignal)
	e.submit(t, c.SessionID, capture)
	e.drive(t, c.SessionID)
	firstScore, err := scoring.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	firstDecision, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)

	if _, err := e.orch.RequestRescore(context.Background(), e.tenantID, c.SessionID, "rev_2", uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a re-score with nothing new: %v", err)
	}

	e.script.set(verification.EvidenceLiveness, capture, verification.ResultPass)
	must(t, e.orch.RequestCheck(context.Background(), e.tenantID, c.SessionID, verification.EvidenceLiveness, capture, uuid.NewString()))
	e.runOnly(t, c.SessionID, verification.EvidenceLiveness)
	if step, err := e.orch.RequestRescore(context.Background(), e.tenantID, c.SessionID, "rev_2", uuid.NewString()); err != nil || step.To != verification.StateScoring {
		t.Fatalf("RequestRescore: %+v %v", step, err)
	}

	if step := e.drive(t, c.SessionID); step.To != verification.StateVerified {
		t.Fatalf("after the re-score the session is %s", step.To)
	}
	old, err := scoring.Load(context.Background(), e.pool, e.tenantID, firstScore.ScoreResultID)
	must(t, err)
	if old.State != scoring.StateSuperseded {
		t.Fatalf("the first score is %s", old.State)
	}
	prior, err := policy.Load(context.Background(), e.pool, e.tenantID, firstDecision.DecisionID)
	must(t, err)
	if prior.State != policy.StateSuperseded {
		t.Fatalf("the review decision is %s", prior.State)
	}
	final, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if final.Decision.Outcome != policy.OutcomeVerified || final.Decision.Basis != policy.BasisAutomated {
		t.Fatalf("final decision %s %s", final.Decision.Outcome, final.Decision.Basis)
	}
	if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestAnInstitutionDoesNotOnboardTheSamePersonTwice(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	first := e.toCapture(t, p)
	e.submit(t, first.SessionID, p.capture())
	if step := e.drive(t, first.SessionID); step.To != verification.StateVerified {
		t.Fatalf("first session %s", step.To)
	}

	second := e.toCapture(t, p)
	e.submit(t, second.SessionID, p.capture())
	step := e.drive(t, second.SessionID)
	if step.To != verification.StateManualReview {
		t.Fatalf("the same person onboarded again ended %s", step.To)
	}
	decision, err := policy.Current(context.Background(), e.pool, e.tenantID, second.SessionID)
	must(t, err)
	if !slices.Contains(decision.Decision.ReasonCodes, policy.ReasonDuplicateBlockFound) {
		t.Fatalf("review reasons %v", decision.Decision.ReasonCodes)
	}
}

func TestACDDRefreshAppendsAVersionToTheSameBlock(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	initial := e.toCapture(t, p)
	e.submit(t, initial.SessionID, p.capture())
	e.drive(t, initial.SessionID)

	refresh := e.create(t, "CDD_REFRESH", &initial.BlockID)
	if refresh.BlockID != initial.BlockID {
		t.Fatal("a refresh opened a different block")
	}
	e.receive(t, refresh.SessionID, p)
	if step := e.drive(t, refresh.SessionID); step.Waiting != onboarding.WaitingForCapture {
		t.Fatalf("refresh waits for %q", step.Waiting)
	}
	e.submit(t, refresh.SessionID, p.capture())
	if step := e.drive(t, refresh.SessionID); step.To != verification.StateVerified {
		t.Fatalf("refresh ended %s", step.To)
	}
	block, err := identityblock.Load(context.Background(), e.pool, e.tenantID, initial.BlockID)
	must(t, err)
	if block.State != identityblock.StateActive || block.CurrentVersionNo != 2 {
		t.Fatalf("block %s at version %d after a refresh", block.State, block.CurrentVersionNo)
	}
}

func TestASessionIsJudgedUnderThePolicyItWasCreatedUnder(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	c := e.toCapture(t, p)

	// A new policy version that rejects low quality outright is loaded mid-flight.
	v1, err := e.policies.Current(e.instID)
	must(t, err)
	must(t, e.policies.Add(e.policy(t, "policy-v1.1.0", "REJECTED")))

	e.script.set(verification.EvidenceLiveness, "*", verification.ResultUnknown, verification.ReasonLowQuality)
	e.submit(t, c.SessionID, p.capture())
	if step := e.drive(t, c.SessionID); step.To != verification.StateManualReview {
		t.Fatalf("judged under the new policy: %s", step.To)
	}
	decision, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if decision.Decision.PolicyVersion != "policy-v1.0.0" || decision.Decision.PolicyDigest != v1.Digest() {
		t.Fatalf("decided under %s %s", decision.Decision.PolicyVersion, decision.Decision.PolicyDigest)
	}
	if _, err := onboarding.NewPolicySet(v1, e.policy(t, "policy-v1.0.0", "REJECTED")); err == nil {
		t.Fatal("two different files were accepted as one policy version")
	}
}

// T-FR-07 (F7): a manual review that passes its SLA expires the session and
// discards its provisional block.
func TestSessionsEndByCancellationOrExpiry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	c := e.create(t, "INITIAL", nil)
	e.receive(t, c.SessionID, newPerson())
	_, err := e.orch.Advance(ctx, e.tenantID, c.SessionID)
	must(t, err)
	if _, err := e.orch.Expire(ctx, e.tenantID, c.SessionID); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("expiring a session inside its TTL: %v", err)
	}
	if step, err := e.orch.Cancel(ctx, e.tenantID, c.SessionID, "prin_channel"); err != nil || step.To != verification.StateCancelled {
		t.Fatalf("Cancel: %+v %v", step, err)
	}
	if n := e.count(t, `SELECT count(*) FROM verification_checks WHERE session_id = $1 AND state = 'CANCELLED'`, c.SessionID); n != 3 {
		t.Fatalf("%d checks cancelled", n)
	}
	block, err := identityblock.Load(ctx, e.pool, e.tenantID, c.BlockID)
	must(t, err)
	if block.State != identityblock.StateDiscarded {
		t.Fatalf("block %s after cancellation", block.State)
	}

	stale := e.create(t, "INITIAL", nil)
	if _, err := e.pool.Exec(ctx, `UPDATE verification_sessions SET expires_at = now() - interval '1 second' WHERE session_id = $1`, stale.SessionID); err != nil {
		t.Fatalf("age session: %v", err)
	}
	if step, err := e.orch.Expire(ctx, e.tenantID, stale.SessionID); err != nil || step.To != verification.StateExpired {
		t.Fatalf("Expire: %+v %v", step, err)
	}

	p := newPerson()
	review := e.toCapture(t, p)
	e.script.set(verification.EvidenceLiveness, "*", verification.ResultUnknown, verification.ReasonInconclusiveSignal)
	e.submit(t, review.SessionID, p.capture())
	e.drive(t, review.SessionID)
	if _, err := e.orch.Cancel(ctx, e.tenantID, review.SessionID, "prin_channel"); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("cancelling a session under review: %v", err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE verification_sessions SET review_due_at = now() - interval '1 second' WHERE session_id = $1`, review.SessionID); err != nil {
		t.Fatalf("age review: %v", err)
	}
	if step, err := e.orch.Expire(ctx, e.tenantID, review.SessionID); err != nil || step.To != verification.StateExpired {
		t.Fatalf("expiring a review past its SLA: %+v %v", step, err)
	}
	block, err = identityblock.Load(ctx, e.pool, e.tenantID, review.BlockID)
	must(t, err)
	if block.State != identityblock.StateDiscarded {
		t.Fatalf("block %s after review expiry", block.State)
	}
}

// Advance may be called by any number of workers at once.
func TestConcurrentAdvancesSettleOnOneOutcome(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	c := e.toCapture(t, p)
	e.submit(t, c.SessionID, p.capture())
	ctx := context.Background()

	for i := 0; i < 20 && e.state(t, c.SessionID) != verification.StateVerified; i++ {
		outstanding, err := verification.OutstandingChecks(ctx, e.pool, e.tenantID, c.SessionID)
		must(t, err)
		var wg sync.WaitGroup
		errs := make(chan error, 8+len(outstanding))
		for _, ref := range outstanding {
			wg.Add(1)
			go func() { defer wg.Done(); errs <- e.worker.Run(ctx, ref) }()
		}
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := e.orch.Advance(ctx, e.tenantID, c.SessionID)
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent step: %v", err)
			}
		}
	}
	if s := e.state(t, c.SessionID); s != verification.StateVerified {
		t.Fatalf("the session settled at %s", s)
	}
	for what, sql := range map[string]string{
		"score results":  `SELECT count(*) FROM score_results WHERE session_id = $1`,
		"decisions":      `SELECT count(*) FROM decisions WHERE session_id = $1`,
		"block versions": `SELECT count(*) FROM identity_block_versions WHERE source_session_id = $1`,
	} {
		if n := e.count(t, sql, c.SessionID); n != 1 {
			t.Fatalf("%d %s, want 1", n, what)
		}
	}
	if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

// P1.3/S3: attempts exhausted at the cap are insufficient evidence, never a pass.
func TestExhaustedAttemptsAreInsufficientEvidence(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	c := e.toCapture(t, p)
	e.script.unavailable(verification.EvidenceLiveness)
	e.submit(t, c.SessionID, p.capture())

	step := e.drive(t, c.SessionID)
	if step.To != verification.StateManualReview {
		t.Fatalf("a liveness provider down for every attempt left the session %s", step.To)
	}
	if n := e.count(t, `SELECT count(*) FROM verification_checks WHERE session_id = $1 AND check_type = 'LIVENESS'`, c.SessionID); n != 3 {
		t.Fatalf("%d liveness attempts, want the cap of 3", n)
	}
	decision, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if decision.Decision.Rule != policy.RuleInsufficientEvidence ||
		!slices.Contains(decision.Decision.ReasonCodes, verification.ReasonProviderUnavailable) {
		t.Fatalf("decision %s %s %v", decision.Decision.Outcome, decision.Decision.Rule, decision.Decision.ReasonCodes)
	}
	score, err := scoring.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if score.Result.Score != nil {
		t.Fatalf("an exhausted liveness produced score %d; there is no default score", *score.Result.Score)
	}
}

// T-FR-01: a document check whose provider is down for every attempt ends in
// exhaustion, and the session goes to review, never to a pass.
func TestAnUnavailableDocumentProviderEndsInReview(t *testing.T) {
	e := newEnv(t)
	p := newPerson()
	e.script.unavailable(verification.EvidenceDocumentSourceSignature)
	c := e.create(t, "INITIAL", nil)
	e.receive(t, c.SessionID, p)
	if step := e.drive(t, c.SessionID); step.Waiting != onboarding.WaitingForCapture {
		t.Fatalf("with the signature provider down the document stage ended waiting for %q", step.Waiting)
	}
	e.submit(t, c.SessionID, p.capture())
	if step := e.drive(t, c.SessionID); step.To != verification.StateManualReview {
		t.Fatalf("the session ended %s", step.To)
	}
	decision, err := policy.Current(context.Background(), e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if !slices.Contains(decision.Decision.ReasonCodes, verification.ReasonProviderUnavailable) {
		t.Fatalf("review reasons %v", decision.Decision.ReasonCodes)
	}
	if n := e.count(t, `SELECT count(*) FROM evidence WHERE session_id = $1 AND evidence_type = 'DOCUMENT_SOURCE_SIGNATURE' AND check_id IS NULL`, c.SessionID); n != 1 {
		t.Fatalf("%d exhaustion records, want 1", n)
	}
}

// T-FR-06 (F6): a scoring engine that fails does not strand the session. §27.5
// says every way an engine can fail becomes an ERRORED ScoreResult rather than a
// Go error, because the session still needs something to decide on; policy maps
// ERRORED to manual review, and the SCORE_ERRORED audit record is what an
// operator is alerted on.
//
// The point of the test is that the *session* survives a broken engine: a
// customer who did nothing wrong reaches a human instead of a dead end, and the
// block they are waiting on is not activated on an absent score.
func TestABrokenScoringEngineGoesToReviewWithAnErroredResult(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		fault  engineFault
		reason string
	}{
		"the engine returns an error": {
			fault:  engineFault{err: errors.New("feature store unreachable")},
			reason: scoring.ReasonEngineFailed,
		},
		"the engine panics": {
			fault:  engineFault{panics: true},
			reason: scoring.ReasonEngineFailed,
		},
		"the engine runs past its deadline": {
			fault:  engineFault{runs: 3 * time.Second},
			reason: scoring.ReasonEngineTimeout,
		},
		"the engine returns a score outside its own bounds": {
			fault: engineFault{returns: &scoring.Result{
				Status: scoring.StatusGenerated, Score: ptr(5000),
				ModelVersion: scoring.StubV0{}.ModelVersion(), FeatureSchemaVersion: scoring.StubV0{}.FeatureSchemaVersion(),
			}},
			reason: scoring.ReasonEngineFailed,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.engine.breaks(c.fault)

			p := newPerson()
			created := e.toCapture(t, p)
			e.submit(t, created.SessionID, p.capture())
			if step := e.drive(t, created.SessionID); step.To != verification.StateManualReview {
				t.Fatalf("with a broken engine the session is %s, want MANUAL_REVIEW", step.To)
			}

			// There is a ScoreResult, and it is ERRORED with a reason — not an
			// absent row, and not a score the engine never produced.
			score, err := scoring.Current(ctx, e.pool, e.tenantID, created.SessionID)
			must(t, err)
			if score.State != scoring.StateErrored {
				t.Fatalf("the score result is %s, want ERRORED", score.State)
			}
			if score.Result.Score != nil {
				t.Fatalf("an ERRORED result carries score %d; there is no default score", *score.Result.Score)
			}
			if len(score.Result.ReasonCodes) != 1 || score.Result.ReasonCodes[0] != c.reason {
				t.Fatalf("reasons %v, want exactly [%s]", score.Result.ReasonCodes, c.reason)
			}

			// The decision says why, under its own rule, so a reviewer opening
			// it is not left guessing whether the customer or the engine failed.
			decision, err := policy.Current(ctx, e.pool, e.tenantID, created.SessionID)
			must(t, err)
			if decision.Decision.Outcome != policy.OutcomeManualReview ||
				decision.Decision.Rule != policy.RuleScoringErrored ||
				!slices.Contains(decision.Decision.ReasonCodes, policy.ReasonScoringErrored) {
				t.Fatalf("decision %s under %s %v", decision.Decision.Outcome, decision.Decision.Rule, decision.Decision.ReasonCodes)
			}

			// The alert: F6's own audit record, in the institution's own tenant.
			if n := e.count(t, `SELECT count(*) FROM audit_records
				WHERE tenant_id = $1 AND audit_type = 'SCORE_ERRORED' AND target_id = $2`,
				e.tenantID, score.ScoreResultID.String()); n != 1 {
				t.Fatalf("%d SCORE_ERRORED audit records; an operator has nothing to alert on", n)
			}

			// Nothing was activated on the strength of a score that does not exist.
			block, err := identityblock.Load(ctx, e.pool, e.tenantID, created.BlockID)
			must(t, err)
			if block.State != identityblock.StateProvisional {
				t.Fatalf("the block is %s while its score errored", block.State)
			}

			// And the session is not stuck: once the engine is mended, a
			// re-score supersedes the errored result and the session finishes.
			e.engine.mends()
			if step, err := e.orch.RequestRescore(ctx, e.tenantID, created.SessionID, "rev_1", uuid.NewString()); err != nil ||
				step.To != verification.StateScoring {
				t.Fatalf("RequestRescore after mending the engine: %+v %v", step, err)
			}
			if step := e.drive(t, created.SessionID); step.To != verification.StateVerified {
				t.Fatalf("after the re-score the session is %s, want VERIFIED", step.To)
			}
			errored, err := scoring.Load(ctx, e.pool, e.tenantID, score.ScoreResultID)
			must(t, err)
			if errored.State != scoring.StateSuperseded {
				t.Fatalf("the errored result is %s after the re-score; nothing is edited in place", errored.State)
			}
			// Two rows: the engine's failure and the score that replaced it.
			// The failure is still readable, which is how anyone later can see
			// that this session was decided by a human for an engine's reasons.
			if n := e.count(t, `SELECT count(*) FROM score_results WHERE session_id = $1`, created.SessionID); n != 2 {
				t.Fatalf("%d score results, want the failure and its replacement", n)
			}
			final, err := scoring.Current(ctx, e.pool, e.tenantID, created.SessionID)
			must(t, err)
			if final.State != scoring.StateGenerated || final.Result.Score == nil {
				t.Fatalf("the result after the re-score is %s with score %v", final.State, final.Result.Score)
			}
			if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
				t.Fatalf("audit chain: %v", err)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }
