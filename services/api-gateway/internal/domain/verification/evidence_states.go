package verification

import "ukyc/services/api-gateway/internal/kernel/fsm"

// Evidence is an immutable finding. Its *status* moves; its content never does.
//
// That split is why the machine below has no "corrected" or "updated" state. A
// finding that turns out to be wrong is INVALIDATED and a new one is recorded;
// editing it would rewrite what the system believed at the moment it decided,
// which is exactly what an auditor needs to be able to reconstruct
// (docs/phase-1/10-state-machines.md §30.6).
//
// UNKNOWN is a first-class result, carried in the record's content rather than
// its status. It never becomes PASS, FAIL or zero: "we could not tell" is
// information, and collapsing it into either answer is how an unverified
// customer becomes a verified one.

// EvidenceState is the status of a finding, persisted in evidence.state.
type EvidenceState string

const (
	// EvidenceActive is usable within its valid_until.
	EvidenceActive EvidenceState = "ACTIVE"
	// EvidenceConsumed has been used by a decision or an authorization. Single
	// use, and still invalidatable afterwards.
	EvidenceConsumed EvidenceState = "CONSUMED"
	// EvidenceSuperseded was replaced by a newer attempt before it was used.
	EvidenceSuperseded EvidenceState = "SUPERSEDED"
	// EvidenceExpired passed its freshness bound before it was used.
	EvidenceExpired EvidenceState = "EXPIRED"
	// EvidenceInvalidated was later found untrustworthy — a provider
	// compromise, a model recall.
	EvidenceInvalidated EvidenceState = "INVALIDATED"
)

// Evidence triggers.
const (
	TriggerRecordEvidence     fsm.Trigger = "record"
	TriggerConsumeEvidence    fsm.Trigger = "consume"
	TriggerSupersedeEvidence  fsm.Trigger = "supersede"
	TriggerExpireEvidence     fsm.Trigger = "expire_evidence"
	TriggerInvalidateEvidence fsm.Trigger = "invalidate"
)

// EvidenceMachine implements docs/phase-1/10-state-machines.md §30.6.
var EvidenceMachine = fsm.MustNew(fsm.Definition[EvidenceState]{
	Name: "evidence",
	Doc:  "docs/phase-1/10-state-machines.md §30.6",
	States: []fsm.StateSpec[EvidenceState]{
		{State: EvidenceActive, Kind: fsm.KindInitial, Doc: "Usable within valid_until"},
		{State: EvidenceConsumed, Kind: fsm.KindIntermediate, Doc: "Used by a decision or authorization; single use"},
		{State: EvidenceSuperseded, Kind: fsm.KindTerminal, Doc: "Replaced by a newer attempt before use"},
		{State: EvidenceExpired, Kind: fsm.KindTerminal, Doc: "Past its freshness bound before use"},
		{State: EvidenceInvalidated, Kind: fsm.KindTerminal, Doc: "Found untrustworthy after the fact"},
	},
	Transitions: []fsm.Transition[EvidenceState]{
		{
			Trigger: TriggerRecordEvidence,
			To:      EvidenceActive,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "EvidenceRecorded",
			Audit:   "EVIDENCE_RECORDED",
			Doc:     "Provenance is mandatory: a record whose origin cannot be named is rejected at insert.",
		},
		{
			Trigger: TriggerConsumeEvidence,
			From:    []EvidenceState{EvidenceActive},
			To:      EvidenceConsumed,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "EvidenceConsumed",
			Audit:   "EVIDENCE_CONSUMED",
			Doc:     "Single use. A second consumption is a conflict and an integrity alert, not an idempotent no-op.",
		},
		{
			Trigger: TriggerSupersedeEvidence,
			From:    []EvidenceState{EvidenceActive},
			To:      EvidenceSuperseded,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "EvidenceSuperseded",
			Audit:   "EVIDENCE_SUPERSEDED",
			Doc:     "Only before consumption: evidence a decision already rested on stays where it is.",
		},
		{
			Trigger: TriggerExpireEvidence,
			From:    []EvidenceState{EvidenceActive},
			To:      EvidenceExpired,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "EvidenceExpired",
			Audit:   "EVIDENCE_EXPIRED",
			Doc:     "Swept, and also evaluated lazily at use, so a sweeper that falls behind cannot make stale evidence usable.",
		},
		{
			Trigger: TriggerInvalidateEvidence,
			From:    []EvidenceState{EvidenceActive, EvidenceConsumed},
			To:      EvidenceInvalidated,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance, fsm.ActorInstitution},
			Event:   "EvidenceInvalidated",
			Audit:   "EVIDENCE_INVALIDATED",
			Doc:     "Opens review tasks for whatever consumed it. No decision is reversed automatically: that is a judgement, not a cascade.",
		},
	},
})

func init() {
	fsm.Register("evidence", "state", EvidenceMachine)
}
