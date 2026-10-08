// Package verification implements the onboarding session lifecycle.
//
// A session is one institution verifying one customer once. It owns the stages,
// the frozen check plan and the decision; the checks and the evidence they
// produce are separate aggregates, because an attempt and a result are
// different things with different lifetimes
// (docs/phase-1/03-verification-ovd-evidence.md §12–13).
//
// Two session types share one table. ONBOARDING_FULL runs document, liveness
// and identity stages; ONBOARDING_REUSE takes a delivered credential as intake
// evidence and runs the relying institution's own checks. Sharing the machine
// keeps "what may happen next" in one place; the check plan is what differs.
package verification

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is the session lifecycle state, persisted in verification_sessions.state.
type State string

const (
	// StateCreated holds a session with its check plan frozen.
	StateCreated State = "CREATED"
	// StateDocumentPending has document checks outstanding (FULL).
	StateDocumentPending State = "DOCUMENT_PENDING"
	// StateDocumentVerified completed the document stage with no hard-gate FAIL.
	// UNKNOWN evidence does not stop the stage; it is resolved at decision time.
	StateDocumentVerified State = "DOCUMENT_VERIFIED"
	// StateLivenessPending has the liveness check outstanding (FULL).
	StateLivenessPending State = "LIVENESS_PENDING"
	// StateLivenessVerified completed the liveness stage with no FAIL.
	StateLivenessVerified State = "LIVENESS_VERIFIED"
	// StateIdentityPending has identity checks outstanding (FULL).
	StateIdentityPending State = "IDENTITY_PENDING"
	// StateIdentityVerified completed the identity stage with no FAIL.
	StateIdentityVerified State = "IDENTITY_VERIFIED"
	// StateReuseEvidencePending has reuse intake and own checks outstanding.
	StateReuseEvidencePending State = "REUSE_EVIDENCE_PENDING"
	// StateReuseEvidenceVerified completed the reuse stage with no FAIL.
	StateReuseEvidenceVerified State = "REUSE_EVIDENCE_VERIFIED"
	// StateScoring is running scoring and policy.
	StateScoring State = "SCORING"
	// StateDecisionMade has a decision recorded, with its effects pending.
	StateDecisionMade State = "DECISION_MADE"
	// StateManualReview awaits a reviewer. Deliberately not terminal: a session
	// parked for a human is still in flight, and a terminal state here would
	// make "awaiting review" indistinguishable from "decided".
	StateManualReview State = "MANUAL_REVIEW"
	// StateStepUpRequired is waiting for the customer to supply one more thing
	// (P2.5). Like MANUAL_REVIEW it is deliberately not terminal: a session
	// waiting on a person is still in flight, and a terminal state here would
	// make "we asked for more" indistinguishable from "we decided".
	//
	// It is a separate state from MANUAL_REVIEW because the two wait on
	// different people. A reviewer is staff and has an SLA; a customer is not
	// and does not, and counting one as the other would make a queue of
	// customers look like a backlog of work nobody is doing.
	StateStepUpRequired State = "STEP_UP_REQUIRED"
	// StateVerified is verified with its effects committed.
	StateVerified State = "VERIFIED"
	// StateRejected is rejected.
	StateRejected State = "REJECTED"
	// StateExpired ran past its TTL, or its review SLA elapsed.
	StateExpired State = "EXPIRED"
	// StateCancelled was cancelled by the institution.
	StateCancelled State = "CANCELLED"
)

// Triggers.
const (
	TriggerCreate          fsm.Trigger = "create"
	TriggerStartDocument   fsm.Trigger = "start_document_stage"
	TriggerStartReuse      fsm.Trigger = "start_reuse_stage"
	TriggerDocumentDone    fsm.Trigger = "complete_document_stage"
	TriggerStartLiveness   fsm.Trigger = "start_liveness_stage"
	TriggerLivenessDone    fsm.Trigger = "complete_liveness_stage"
	TriggerStartIdentity   fsm.Trigger = "start_identity_stage"
	TriggerIdentityDone    fsm.Trigger = "complete_identity_stage"
	TriggerReuseDone       fsm.Trigger = "complete_reuse_stage"
	TriggerHardGateFailed  fsm.Trigger = "hard_gate_failed"
	TriggerStartScoring    fsm.Trigger = "start_scoring"
	TriggerRecordDecision  fsm.Trigger = "record_decision"
	TriggerApplyVerified   fsm.Trigger = "apply_verified"
	TriggerApplyRejected   fsm.Trigger = "apply_rejected"
	TriggerOpenReview      fsm.Trigger = "open_manual_review"
	TriggerOpenStepUp      fsm.Trigger = "open_step_up"
	TriggerStepUpSubmitted fsm.Trigger = "submit_step_up_evidence"
	TriggerRescore         fsm.Trigger = "request_rescore"
	TriggerResolveVerified fsm.Trigger = "resolve_review_verified"
	TriggerResolveRejected fsm.Trigger = "resolve_review_rejected"
	TriggerExpire          fsm.Trigger = "expire"
	TriggerCancel          fsm.Trigger = "cancel"
)

// preScoring are the states a session can be expired or cancelled from: every
// stage before a decision exists. After a decision the outcome is recorded and
// cancelling it would erase an answer rather than stop a process.
var preScoring = []State{
	StateCreated,
	StateDocumentPending, StateDocumentVerified,
	StateLivenessPending, StateLivenessVerified,
	StateIdentityPending, StateIdentityVerified,
	StateReuseEvidencePending, StateReuseEvidenceVerified,
}

// gateFailFrom are the pending stages a hard-gate failure short-circuits from.
// A gate failure is a security assertion, not a score input, so it ends the
// session where it stands rather than letting the remaining checks run.
var gateFailFrom = []State{
	StateDocumentPending, StateLivenessPending,
	StateIdentityPending, StateReuseEvidencePending,
}

// Machine is the validated session lifecycle.
//
// It implements docs/phase-1/10-state-machines.md §30.4. The conformance suite
// in internal/schemacheck walks every state and trigger in the cross product
// against this table.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "verification_session",
	Doc:  "docs/phase-1/10-state-machines.md §30.4",
	States: []fsm.StateSpec[State]{
		{State: StateCreated, Kind: fsm.KindInitial, Doc: "Session created with a frozen check plan"},
		{State: StateDocumentPending, Kind: fsm.KindIntermediate, Doc: "FULL: document checks outstanding"},
		{State: StateDocumentVerified, Kind: fsm.KindIntermediate, Doc: "FULL: document stage complete, no hard-gate FAIL"},
		{State: StateLivenessPending, Kind: fsm.KindIntermediate, Doc: "FULL: liveness check outstanding"},
		{State: StateLivenessVerified, Kind: fsm.KindIntermediate, Doc: "FULL: liveness stage complete, no FAIL"},
		{State: StateIdentityPending, Kind: fsm.KindIntermediate, Doc: "FULL: identity checks outstanding"},
		{State: StateIdentityVerified, Kind: fsm.KindIntermediate, Doc: "FULL: identity stage complete, no FAIL"},
		{State: StateReuseEvidencePending, Kind: fsm.KindIntermediate, Doc: "REUSE: intake and own checks outstanding"},
		{State: StateReuseEvidenceVerified, Kind: fsm.KindIntermediate, Doc: "REUSE: stage complete, no FAIL"},
		{State: StateScoring, Kind: fsm.KindIntermediate, Doc: "Gates passed; scoring and policy running"},
		{State: StateDecisionMade, Kind: fsm.KindIntermediate, Doc: "Decision recorded; post-decision effects pending"},
		{State: StateManualReview, Kind: fsm.KindIntermediate, Doc: "Awaiting reviewer resolution; not terminal"},
		{State: StateStepUpRequired, Kind: fsm.KindIntermediate, Doc: "Awaiting further evidence from the customer; not terminal"},
		{State: StateVerified, Kind: fsm.KindTerminal, Doc: "Verified; post-decision effects committed"},
		{State: StateRejected, Kind: fsm.KindTerminal, Doc: "Rejected"},
		{State: StateExpired, Kind: fsm.KindTerminal, Doc: "Session or review TTL elapsed"},
		{State: StateCancelled, Kind: fsm.KindTerminal, Doc: "Cancelled by the institution"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerCreate,
			To:      StateCreated,
			Actors:  []fsm.ActorKind{fsm.ActorInstitution},
			Event:   "VerificationSessionCreated",
			Audit:   "VERIFICATION_SESSION_CREATED",
			Doc:     "The check plan version is frozen here, so a mid-flight policy change cannot alter what this session was judged against.",
		},
		{
			Trigger: TriggerStartDocument,
			From:    []State{StateCreated},
			To:      StateDocumentPending,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStageStarted",
			Audit:   "VERIFICATION_STAGE_STARTED",
			Doc:     "FULL only. Inserts the document checks and their outbox rows in the same transaction.",
		},
		{
			Trigger: TriggerStartReuse,
			From:    []State{StateCreated},
			To:      StateReuseEvidencePending,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStageStarted",
			Audit:   "VERIFICATION_STAGE_STARTED",
			Doc:     "REUSE only.",
		},
		{
			Trigger: TriggerDocumentDone,
			From:    []State{StateDocumentPending},
			To:      StateDocumentVerified,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStageCompleted",
			Audit:   "VERIFICATION_STAGE_COMPLETED",
		},
		{
			Trigger: TriggerStartLiveness,
			From:    []State{StateDocumentVerified},
			To:      StateLivenessPending,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStageStarted",
			Audit:   "VERIFICATION_STAGE_STARTED",
			Doc:     "Issues the capture challenge alongside the check.",
		},
		{
			Trigger: TriggerLivenessDone,
			From:    []State{StateLivenessPending},
			To:      StateLivenessVerified,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStageCompleted",
			Audit:   "VERIFICATION_STAGE_COMPLETED",
		},
		{
			Trigger: TriggerStartIdentity,
			From:    []State{StateLivenessVerified},
			To:      StateIdentityPending,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStageStarted",
			Audit:   "VERIFICATION_STAGE_STARTED",
		},
		{
			Trigger: TriggerIdentityDone,
			From:    []State{StateIdentityPending},
			To:      StateIdentityVerified,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStageCompleted",
			Audit:   "VERIFICATION_STAGE_COMPLETED",
		},
		{
			Trigger: TriggerReuseDone,
			From:    []State{StateReuseEvidencePending},
			To:      StateReuseEvidenceVerified,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStageCompleted",
			Audit:   "VERIFICATION_STAGE_COMPLETED",
		},
		{
			Trigger: TriggerHardGateFailed,
			From:    gateFailFrom,
			To:      StateDecisionMade,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationHardGateFailed",
			Audit:   "VERIFICATION_HARD_GATE_FAILED",
			Doc:     "Short-circuit. Outstanding checks are cancelled, the ScoreResult is NOT_SCORED and the decision is REJECTED; the scoring engine is never called.",
		},
		{
			Trigger: TriggerStartScoring,
			From:    []State{StateIdentityVerified, StateReuseEvidenceVerified},
			To:      StateScoring,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationScoringStarted",
			Audit:   "VERIFICATION_SCORING_STARTED",
			Doc:     "Reached only when gate evaluation found no FAIL.",
		},
		{
			Trigger: TriggerRecordDecision,
			From:    []State{StateScoring},
			To:      StateDecisionMade,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "DecisionRecorded",
			Audit:   "DECISION_RECORDED",
		},
		{
			Trigger: TriggerApplyVerified,
			From:    []State{StateDecisionMade},
			To:      StateVerified,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationSessionVerified",
			Audit:   "VERIFICATION_SESSION_VERIFIED",
			Doc:     "Post-decision effects: block ACTIVE, reference ACTIVE, evidence CONSUMED.",
		},
		{
			Trigger: TriggerApplyRejected,
			From:    []State{StateDecisionMade},
			To:      StateRejected,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationSessionRejected",
			Audit:   "VERIFICATION_SESSION_REJECTED",
			Doc:     "Post-decision effects: block DISCARDED, any enrolled reference destroyed.",
		},
		{
			Trigger: TriggerOpenReview,
			From:    []State{StateDecisionMade},
			To:      StateManualReview,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationManualReviewOpened",
			Audit:   "MANUAL_REVIEW_OPENED",
		},
		{
			Trigger: TriggerOpenStepUp,
			From:    []State{StateDecisionMade},
			To:      StateStepUpRequired,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStepUpRequired",
			Audit:   "STEP_UP_REQUIRED",
			Doc:     "The policy asked for one more thing rather than queueing the session for a human.",
		},
		{
			Trigger: TriggerStepUpSubmitted,
			From:    []State{StateStepUpRequired},
			To:      StateScoring,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationStepUpSubmitted",
			Audit:   "STEP_UP_SUBMITTED",
			Doc: "The customer supplied what was asked for and the platform scores again. The actor " +
				"is the platform because the platform is what noticed: the institution's own act is " +
				"the check it asked for, audited immediately before. Attributing this step to the " +
				"institution would credit it with a moment it was not present for.",
		},
		{
			Trigger: TriggerRescore,
			From:    []State{StateManualReview},
			To:      StateScoring,
			Actors:  []fsm.ActorKind{fsm.ActorReviewer},
			Event:   "VerificationRescoreRequested",
			Audit:   "MANUAL_REVIEW_RESCORE",
			Doc:     "The reviewer attached new evidence; the prior ScoreResult is superseded, not replaced.",
		},
		{
			Trigger: TriggerResolveVerified,
			From:    []State{StateManualReview},
			To:      StateVerified,
			Actors:  []fsm.ActorKind{fsm.ActorReviewer},
			Event:   "VerificationSessionVerified",
			Audit:   "MANUAL_REVIEW_RESOLVED",
			Doc:     "Guarded: a reviewer may not resolve VERIFIED while a hard gate has failed.",
		},
		{
			Trigger: TriggerResolveRejected,
			From:    []State{StateManualReview},
			To:      StateRejected,
			Actors:  []fsm.ActorKind{fsm.ActorReviewer},
			Event:   "VerificationSessionRejected",
			Audit:   "MANUAL_REVIEW_RESOLVED",
		},
		{
			Trigger: TriggerExpire,
			From:    append(append([]State{}, preScoring...), StateManualReview, StateStepUpRequired),
			To:      StateExpired,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationSessionExpired",
			Audit:   "VERIFICATION_SESSION_EXPIRED",
			Doc:     "Session TTL, or the review SLA. Applies REJECTED-style effects.",
		},
		{
			Trigger: TriggerCancel,
			From:    preScoring,
			To:      StateCancelled,
			Actors:  []fsm.ActorKind{fsm.ActorInstitution},
			Event:   "VerificationSessionCancelled",
			Audit:   "VERIFICATION_SESSION_CANCELLED",
			Doc:     "Only before a decision exists: cancelling afterwards would erase an answer rather than stop a process.",
		},
	},
})

func init() {
	fsm.Register("verification_sessions", "state", Machine)
}
