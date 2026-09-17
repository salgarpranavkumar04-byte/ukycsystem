package verification

import "ukyc/services/api-gateway/internal/kernel/fsm"

// A check is one *attempt* at a verification, not its result.
//
// Keeping attempts and results apart is what makes a retry honest: a second
// attempt is a new check row with attempt_no + 1 pointing at the one it
// supersedes, rather than a mutation that erases the fact that the first
// attempt happened. A COMPLETED check produces exactly one evidence record;
// ERRORED and TIMED_OUT produce none, because "the provider was unreachable"
// is not a finding about the customer
// (docs/phase-1/10-state-machines.md §30.5).

// CheckState is the attempt lifecycle, persisted in verification_checks.state.
type CheckState string

const (
	// CheckRequested is scheduled, with an outbox row waiting for a worker.
	CheckRequested CheckState = "REQUESTED"
	// CheckInProgress is claimed by a worker under a lease, or open with a reviewer.
	CheckInProgress CheckState = "IN_PROGRESS"
	// CheckCompleted produced exactly one evidence record.
	CheckCompleted CheckState = "COMPLETED"
	// CheckErrored hit a transport or provider error and produced no evidence.
	CheckErrored CheckState = "ERRORED"
	// CheckTimedOut exceeded the provider timeout or lost its lease.
	CheckTimedOut CheckState = "TIMED_OUT"
	// CheckCancelled was stopped because the session ended or a gate failed.
	CheckCancelled CheckState = "CANCELLED"
)

// Check triggers.
const (
	TriggerScheduleCheck fsm.Trigger = "schedule"
	TriggerClaimCheck    fsm.Trigger = "claim"
	TriggerCompleteCheck fsm.Trigger = "complete"
	TriggerErrorCheck    fsm.Trigger = "error"
	TriggerTimeOutCheck  fsm.Trigger = "time_out"
	TriggerCancelCheck   fsm.Trigger = "cancel_check"
)

// CheckMachine implements docs/phase-1/10-state-machines.md §30.5.
var CheckMachine = fsm.MustNew(fsm.Definition[CheckState]{
	Name: "verification_check",
	Doc:  "docs/phase-1/10-state-machines.md §30.5",
	States: []fsm.StateSpec[CheckState]{
		{State: CheckRequested, Kind: fsm.KindInitial, Doc: "Attempt scheduled; an outbox row carries it to a worker"},
		{State: CheckInProgress, Kind: fsm.KindIntermediate, Doc: "Claimed under a lease, or open with a reviewer"},
		{State: CheckCompleted, Kind: fsm.KindTerminal, Doc: "Produced exactly one evidence record"},
		{State: CheckErrored, Kind: fsm.KindTerminal, Doc: "Transport or provider error; no evidence"},
		{State: CheckTimedOut, Kind: fsm.KindTerminal, Doc: "Provider timeout or lease expiry; no evidence"},
		{State: CheckCancelled, Kind: fsm.KindTerminal, Doc: "Session ended or a hard gate failed"},
	},
	Transitions: []fsm.Transition[CheckState]{
		{
			Trigger: TriggerScheduleCheck,
			To:      CheckRequested,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationCheckRequested",
			Audit:   "CHECK_REQUESTED",
			Doc:     "Unique on (session, check type, subject, attempt_no), so the same attempt cannot be scheduled twice.",
		},
		{
			Trigger: TriggerClaimCheck,
			From:    []CheckState{CheckRequested},
			To:      CheckInProgress,
			Actors:  []fsm.ActorKind{fsm.ActorService, fsm.ActorReviewer},
			Event:   "VerificationCheckStarted",
			Audit:   "CHECK_STARTED",
			Doc:     "Takes a lease. A worker that dies leaves the lease to expire rather than the check to hang.",
		},
		{
			Trigger: TriggerCompleteCheck,
			From:    []CheckState{CheckInProgress},
			To:      CheckCompleted,
			Actors:  []fsm.ActorKind{fsm.ActorService, fsm.ActorReviewer},
			Event:   "VerificationCheckCompleted",
			Audit:   "CHECK_COMPLETED",
			Doc:     "An invalid provider response still completes the check, with UNKNOWN(RESPONSE_INVALID) evidence: the attempt happened and must leave a record.",
		},
		{
			Trigger: TriggerErrorCheck,
			From:    []CheckState{CheckInProgress},
			To:      CheckErrored,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationCheckErrored",
			Audit:   "CHECK_ERRORED",
			Doc:     "Below the attempt cap this schedules a new attempt; at the cap the orchestrator writes exhaustion evidence.",
		},
		{
			Trigger: TriggerTimeOutCheck,
			From:    []CheckState{CheckInProgress},
			To:      CheckTimedOut,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationCheckTimedOut",
			Audit:   "CHECK_TIMED_OUT",
			Doc:     "A late provider result for a timed-out check is discarded and audited, never applied.",
		},
		{
			Trigger: TriggerCancelCheck,
			From:    []CheckState{CheckRequested, CheckInProgress},
			To:      CheckCancelled,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "VerificationCheckCancelled",
			Audit:   "CHECK_CANCELLED",
		},
	},
})

func init() {
	fsm.Register("verification_checks", "state", CheckMachine)
}
