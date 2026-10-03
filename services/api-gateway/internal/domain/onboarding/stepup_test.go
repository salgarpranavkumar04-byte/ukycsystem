package onboarding_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// stepUpPolicy asks the customer for more rather than queueing a human,
// whatever the evidence was unclear about. Kept for the end-to-end test that
// is not yet passing: SubmitStepUp reaches SCORING, and the re-score does not
// then produce a new score, so the session does not settle.
func (e *env) stepUpPolicy(t *testing.T, version string) *policy.Policy {
	t.Helper()
	raw := strings.Replace(fmt.Sprintf(policyTemplate, version, e.instID, "REJECTED"),
		"default: MANUAL_REVIEW", "default: STEP_UP_REQUIRED", 1)
	p, err := policy.Parse([]byte(raw), "dev")
	must(t, err)
	return p
}

// A session nobody comes back to does not sit in step-up for ever.
func TestAStepUpExpiresWithItsSession(t *testing.T) {
	if _, err := verification.Machine.Find(verification.StateStepUpRequired, verification.TriggerExpire); err != nil {
		t.Fatalf("a session waiting for a customer cannot expire: %v", err)
	}
}

// P2.5 end to end: the policy asks the customer for one more thing rather than
// queueing a human to look at an unclear capture, the session waits for *them*,
// and what they supply decides it — with the first score and the first decision
// still readable, which is what makes "why was this person asked for more?"
// answerable.
func TestAStepUpAsksTheCustomerAndTheirAnswerDecidesIt(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	// An inconclusive signal is not retried on the spot, so the customer still
	// has attempts left when the policy asks them to try again.
	must(t, e.policies.Add(e.stepUpPolicy(t, "policy-v1.1.0")))

	p := newPerson()
	c := e.toCapture(t, p)
	capture := p.capture()
	e.script.set(verification.EvidenceLiveness, capture, verification.ResultUnknown, verification.ReasonInconclusiveSignal)
	e.submit(t, c.SessionID, capture)

	step := e.drive(t, c.SessionID)
	if step.To != verification.StateStepUpRequired || step.Waiting != onboarding.WaitingForStepUp {
		t.Fatalf("an unclear capture left the session %s waiting for %q", step.To, step.Waiting)
	}
	// Waiting on a customer is not a reviewer's backlog, and must not start a
	// clock that measures staff.
	if n := e.count(t, `SELECT count(*) FROM verification_sessions
	                     WHERE session_id = $1 AND review_due_at IS NOT NULL`, c.SessionID); n != 0 {
		t.Fatal("a step-up started a reviewer SLA")
	}

	firstScore, err := scoring.Current(ctx, e.pool, e.tenantID, c.SessionID)
	must(t, err)
	firstDecision, err := policy.Current(ctx, e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if firstDecision.Decision.Outcome != policy.OutcomeStepUp {
		t.Fatalf("the decision was %s, want STEP_UP_REQUIRED", firstDecision.Decision.Outcome)
	}

	// Submitting nothing is not submitting: the guard that stops a reviewer
	// re-rolling a score stops an institution doing it too.
	if _, err := e.orch.SubmitStepUp(ctx, e.tenantID, c.SessionID, "inst_channel", uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a step-up was accepted with nothing new: %v", err)
	}

	// The customer tries again, and this time the capture is clear.
	e.script.set(verification.EvidenceLiveness, capture, verification.ResultPass)
	must(t, e.orch.RequestCheck(ctx, e.tenantID, c.SessionID, verification.EvidenceLiveness, capture, uuid.NewString()))
	e.runOnly(t, c.SessionID, verification.EvidenceLiveness)

	if step, err := e.orch.SubmitStepUp(ctx, e.tenantID, c.SessionID, "inst_channel", uuid.NewString()); err != nil ||
		step.To != verification.StateScoring {
		t.Fatalf("SubmitStepUp: %+v %v", step, err)
	}
	if step := e.drive(t, c.SessionID); step.To != verification.StateVerified {
		t.Fatalf("after the step-up the session is %s", step.To)
	}

	// The history is append-only: the step-up superseded, it did not edit.
	old, err := scoring.Load(ctx, e.pool, e.tenantID, firstScore.ScoreResultID)
	must(t, err)
	if old.State != scoring.StateSuperseded {
		t.Fatalf("the first score is %s, want SUPERSEDED", old.State)
	}
	final, err := policy.Current(ctx, e.pool, e.tenantID, c.SessionID)
	must(t, err)
	if final.DecisionID == firstDecision.DecisionID {
		t.Fatal("the step-up edited the decision instead of superseding it")
	}
	if final.Decision.Outcome != policy.OutcomeVerified {
		t.Fatalf("the final outcome is %s", final.Decision.Outcome)
	}
}
