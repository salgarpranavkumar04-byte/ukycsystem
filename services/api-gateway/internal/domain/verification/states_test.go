package verification

import (
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The registry-driven conformance suite in internal/schemacheck already checks
// every state/trigger pair against these tables. The tests here assert the
// properties the design *intends* those tables to have — the ones a plausible
// edit could quietly break while leaving the table internally consistent.

func TestAHardGateFailureShortCircuitsFromEveryPendingStageAndNowhereElse(t *testing.T) {
	pending := map[State]bool{
		StateDocumentPending: true, StateLivenessPending: true,
		StateIdentityPending: true, StateReuseEvidencePending: true,
	}

	for _, s := range Machine.States() {
		_, err := Machine.Find(s, TriggerHardGateFailed)
		if got := err == nil; got != pending[s] {
			t.Errorf("hard_gate_failed from %s: allowed=%v, want %v", s, got, pending[s])
		}
	}

	tr, err := Machine.Find(StateDocumentPending, TriggerHardGateFailed)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if tr.To != StateDecisionMade {
		t.Fatalf("a gate failure goes to %s, want DECISION_MADE so the decision is recorded", tr.To)
	}
}

func TestScoringIsReachableOnlyAfterAllStagesOrWithNewEvidence(t *testing.T) {
	// A session must not reach scoring while a stage is still outstanding: the
	// gates are evaluated on the way in, and skipping a stage skips its gates.
	//
	// The two ways back in are not exceptions to that. Both MANUAL_REVIEW and
	// STEP_UP_REQUIRED are entered from DECISION_MADE, so every stage has
	// already completed and every gate has already run; and both are guarded on
	// new evidence, so neither is a way to score the same facts again.
	allowed := map[State]bool{
		StateIdentityVerified:      true,
		StateReuseEvidenceVerified: true,
		StateManualReview:          true, // a reviewer attached new evidence
		StateStepUpRequired:        true, // the customer supplied what was asked for
	}
	for _, s := range Machine.States() {
		if got := Machine.CanTransition(s, StateScoring); got != allowed[s] {
			t.Errorf("%s -> SCORING: allowed=%v, want %v", s, got, allowed[s])
		}
	}
}

func TestADecidedSessionCannotBeCancelled(t *testing.T) {
	// Cancelling after a decision would erase an answer rather than stop a
	// process.
	for _, s := range []State{StateScoring, StateDecisionMade, StateManualReview, StateVerified, StateRejected} {
		if _, err := Machine.Find(s, TriggerCancel); err == nil {
			t.Errorf("a session in %s can be cancelled", s)
		}
	}
}

func TestManualReviewIsNotTerminalAndResolvesOnlyToAnOutcome(t *testing.T) {
	if Machine.IsTerminal(StateManualReview) {
		t.Fatal("MANUAL_REVIEW is terminal; a session awaiting a human would read as decided")
	}

	want := map[State]bool{StateVerified: true, StateRejected: true, StateExpired: true, StateScoring: true}
	for _, s := range Machine.States() {
		if got := Machine.CanTransition(StateManualReview, s); got != want[s] {
			t.Errorf("MANUAL_REVIEW -> %s: allowed=%v, want %v", s, got, want[s])
		}
	}
}

func TestOnlyAReviewerResolvesAReview(t *testing.T) {
	for _, trigger := range []fsm.Trigger{TriggerResolveVerified, TriggerResolveRejected, TriggerRescore} {
		tr, err := Machine.Find(StateManualReview, trigger)
		if err != nil {
			t.Fatalf("Find(%s): %v", trigger, err)
		}
		for _, actor := range []fsm.ActorKind{fsm.ActorService, fsm.ActorInstitution, fsm.ActorGovernance, fsm.ActorHolder} {
			if fsm.CheckActor(tr, actor) == nil {
				t.Errorf("%s may %s; only a reviewer should", actor, trigger)
			}
		}
		if fsm.CheckActor(tr, fsm.ActorReviewer) != nil {
			t.Errorf("a reviewer may not %s", trigger)
		}
	}
}

func TestTheOrchestratorAloneAdvancesStages(t *testing.T) {
	// Stage transitions are consequences of evidence, not requests. An
	// institution's API key being able to mark its own document stage verified
	// would make the checks decorative.
	serviceOnly := []fsm.Trigger{
		TriggerStartDocument, TriggerDocumentDone, TriggerStartLiveness, TriggerLivenessDone,
		TriggerStartIdentity, TriggerIdentityDone, TriggerStartReuse, TriggerReuseDone,
		TriggerHardGateFailed, TriggerStartScoring, TriggerRecordDecision,
		TriggerApplyVerified, TriggerApplyRejected, TriggerOpenReview,
	}
	for _, trigger := range serviceOnly {
		for _, tr := range Machine.Transitions() {
			if tr.Trigger != trigger {
				continue
			}
			if fsm.CheckActor(tr, fsm.ActorInstitution) == nil {
				t.Errorf("an institution principal may trigger %s", trigger)
			}
		}
	}
}

func TestTheTwoSessionTypesDoNotCrossStages(t *testing.T) {
	// A FULL session's stages never lead into REUSE stages, or a reuse intake
	// could stand in for document verification.
	full := []State{StateDocumentPending, StateDocumentVerified, StateLivenessPending,
		StateLivenessVerified, StateIdentityPending, StateIdentityVerified}
	reuse := []State{StateReuseEvidencePending, StateReuseEvidenceVerified}

	for _, f := range full {
		for _, r := range reuse {
			if Machine.CanTransition(f, r) || Machine.CanTransition(r, f) {
				t.Errorf("%s and %s are connected; the session types must not cross", f, r)
			}
		}
	}
}

// ---------------------------------------------------------------- checks

func TestACheckAttemptIsNeverRetriedInPlace(t *testing.T) {
	// A retry is a new row. If any finished attempt could move back to
	// REQUESTED or IN_PROGRESS, the record of what was tried would be lost.
	for _, s := range []CheckState{CheckCompleted, CheckErrored, CheckTimedOut, CheckCancelled} {
		if !CheckMachine.IsTerminal(s) {
			t.Errorf("check state %s is not terminal", s)
		}
		for _, back := range []CheckState{CheckRequested, CheckInProgress} {
			if CheckMachine.CanTransition(s, back) {
				t.Errorf("a check can move %s -> %s; retries must be new attempts", s, back)
			}
		}
	}
}

func TestOnlyAClaimedCheckCanFinish(t *testing.T) {
	// Completing an unclaimed check would bypass the lease, and with it the
	// guarantee that one worker's result is the one recorded.
	for _, trigger := range []fsm.Trigger{TriggerCompleteCheck, TriggerErrorCheck, TriggerTimeOutCheck} {
		if _, err := CheckMachine.Find(CheckRequested, trigger); err == nil {
			t.Errorf("an unclaimed check can %s", trigger)
		}
		if _, err := CheckMachine.Find(CheckInProgress, trigger); err != nil {
			t.Errorf("a claimed check cannot %s: %v", trigger, err)
		}
	}
}

// ---------------------------------------------------------------- evidence

func TestConsumedEvidenceCanOnlyBeInvalidated(t *testing.T) {
	// Evidence a decision rested on stays where it is. It can be found to be
	// untrustworthy afterwards; it cannot quietly be superseded or expired out
	// from under the decision.
	for _, trigger := range []fsm.Trigger{TriggerSupersedeEvidence, TriggerExpireEvidence, TriggerConsumeEvidence} {
		if _, err := EvidenceMachine.Find(EvidenceConsumed, trigger); err == nil {
			t.Errorf("consumed evidence can %s", trigger)
		}
	}
	if _, err := EvidenceMachine.Find(EvidenceConsumed, TriggerInvalidateEvidence); err != nil {
		t.Errorf("consumed evidence cannot be invalidated: %v", err)
	}
}

func TestEvidenceHasNoWayToChangeItsFinding(t *testing.T) {
	// No state means "corrected". A wrong finding is invalidated and a new one
	// recorded; there is no path back to ACTIVE from anything.
	for _, s := range EvidenceMachine.States() {
		if s != EvidenceActive && EvidenceMachine.CanTransition(s, EvidenceActive) {
			t.Errorf("evidence can return to ACTIVE from %s", s)
		}
	}
}

func TestInvalidationRequiresTrustOperationsNotTheOrchestrator(t *testing.T) {
	// Deciding a provider is compromised is a judgement made by governance or
	// the institution, never an automatic side effect of processing.
	tr, err := EvidenceMachine.Find(EvidenceActive, TriggerInvalidateEvidence)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if fsm.CheckActor(tr, fsm.ActorService) == nil {
		t.Error("a platform service may invalidate evidence")
	}
}

func TestEveryMachineIsRegisteredForSchemaParity(t *testing.T) {
	want := map[string]string{
		"verification_session": "verification_sessions",
		"verification_check":   "verification_checks",
		"evidence":             "evidence",
	}
	got := map[string]string{}
	for _, b := range fsm.Registry() {
		got[b.Aggregate] = b.Table
	}
	for aggregate, table := range want {
		if got[aggregate] != table {
			t.Errorf("%s is registered against %q, want %q", aggregate, got[aggregate], table)
		}
	}
}
