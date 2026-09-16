// Package institution implements the participating-institution lifecycle.
//
// An institution is the legal trust principal: it issues credentials, owns
// Identity Blocks and registers signing keys. It is distinct from a tenant,
// which is the operational and authentication boundary
// (docs/phase-1/01-overview-scope-principles.md §5.4).
//
// Capabilities are deliberately separate from state. An ACTIVE institution is
// not automatically allowed to issue: can_issue and can_rely are granted by
// trust governance, so "is operating normally" and "is trusted to vouch for
// customers" stay different questions.
package institution

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is the institution lifecycle state, persisted in institutions.state.
type State string

const (
	// StateRegistered holds a submitted legal entity and admin key.
	StateRegistered State = "REGISTERED"
	// StatePendingVerification is governance due diligence in progress.
	StatePendingVerification State = "PENDING_VERIFICATION"
	// StateActive may act, subject to its capability flags.
	StateActive State = "ACTIVE"
	// StateSuspended is temporarily barred from issuing and relying.
	StateSuspended State = "SUSPENDED"
	// StateRejected is a refused registration.
	StateRejected State = "REJECTED"
	// StateRevoked is permanently removed from trust.
	StateRevoked State = "REVOKED"
)

// Triggers.
const (
	TriggerRegister    fsm.Trigger = "register"
	TriggerSubmitProof fsm.Trigger = "submit_proof_of_possession"
	TriggerApprove     fsm.Trigger = "approve"
	TriggerReject      fsm.Trigger = "reject"
	TriggerSuspend     fsm.Trigger = "suspend"
	TriggerReinstate   fsm.Trigger = "reinstate"
	TriggerRevoke      fsm.Trigger = "revoke"
)

// Machine is the validated institution lifecycle.
//
// It implements docs/phase-1/10-state-machines.md §30.1. Every transition there
// appears here, and the package test asserts the two agree on both the legal
// transitions and the illegal ones.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "institution",
	Doc:  "docs/phase-1/10-state-machines.md §30.1",
	States: []fsm.StateSpec[State]{
		{State: StateRegistered, Kind: fsm.KindInitial, Doc: "Legal entity and admin key submitted"},
		{State: StatePendingVerification, Kind: fsm.KindIntermediate, Doc: "Governance due diligence in progress"},
		{State: StateActive, Kind: fsm.KindIntermediate, Doc: "May act per capabilities (can_issue, can_rely)"},
		{State: StateSuspended, Kind: fsm.KindIntermediate, Doc: "Temporarily barred from issuing and relying"},
		{State: StateRejected, Kind: fsm.KindTerminal, Doc: "Registration refused"},
		{State: StateRevoked, Kind: fsm.KindTerminal, Doc: "Permanently removed from trust"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerRegister,
			To:      StateRegistered,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance},
			Event:   "InstitutionRegistered",
			Audit:   "INSTITUTION_REGISTERED",
			Doc:     "Governance records the legal entity and its institution_admin public key.",
		},
		{
			Trigger: TriggerSubmitProof,
			From:    []State{StateRegistered},
			To:      StatePendingVerification,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance},
			Event:   "InstitutionVerificationStarted",
			Audit:   "INSTITUTION_VERIFICATION_STARTED",
			Doc:     "Proof of possession for the admin key verified against a single-use registry nonce.",
		},
		{
			Trigger: TriggerApprove,
			From:    []State{StatePendingVerification},
			To:      StateActive,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance},
			Event:   "InstitutionActivated",
			Audit:   "INSTITUTION_ACTIVATED",
			Doc:     "Due diligence complete; capabilities are granted separately.",
		},
		{
			Trigger: TriggerReject,
			From:    []State{StatePendingVerification},
			To:      StateRejected,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance},
			Event:   "InstitutionRejected",
			Audit:   "INSTITUTION_REJECTED",
		},
		{
			Trigger: TriggerSuspend,
			From:    []State{StateActive},
			To:      StateSuspended,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance, fsm.ActorInstitution},
			Event:   "InstitutionSuspended",
			Audit:   "INSTITUTION_SUSPENDED",
			Doc:     "Governance, or the institution itself with an admin co-signature.",
		},
		{
			Trigger: TriggerReinstate,
			From:    []State{StateSuspended},
			To:      StateActive,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance},
			Event:   "InstitutionReinstated",
			Audit:   "INSTITUTION_REINSTATED",
		},
		{
			Trigger: TriggerRevoke,
			From:    []State{StateActive, StateSuspended},
			To:      StateRevoked,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance},
			Event:   "InstitutionRevoked",
			Audit:   "INSTITUTION_REVOKED",
			Doc:     "Terminal. Cascades every signing key to KEY_REVOKED(INSTITUTION_REVOKED).",
		},
	},
})

func init() {
	// Lets the schema parity test compare this table against the database
	// constraint without knowing about institutions specifically.
	fsm.Register("institutions", "state", Machine)
}
