// Package biometricref is the Holder Biometric Reference: a face template an
// institution keeps, with the holder's explicit consent, so the same person can
// later be matched 1:1 when they reuse their KYC
// (docs/phase-1/10-state-machines.md §30.10).
//
// It is created only from a live capture that passed liveness and identity
// match, never from a document or Aadhaar image. It is encrypted under the
// institution's biometric key, follows its identity block's lifecycle, and is
// destroyed — its key shredded — when consent is revoked, the block ends, or it
// ages out. Matching against it is Phase 1B.
package biometricref

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is the reference lifecycle.
type State string

const (
	StateEnrolled  State = "ENROLLED"
	StateActive    State = "ACTIVE"
	StateSuspended State = "SUSPENDED"
	StateExpired   State = "EXPIRED"
	StateRevoked   State = "REVOKED"
	StateDestroyed State = "DESTROYED"
)

// Triggers.
const (
	TriggerEnroll    fsm.Trigger = "enroll_reference"
	TriggerActivate  fsm.Trigger = "activate_reference"
	TriggerDiscard   fsm.Trigger = "discard_reference"
	TriggerSuspend   fsm.Trigger = "suspend_reference"
	TriggerReinstate fsm.Trigger = "reinstate_reference"
	TriggerExpire    fsm.Trigger = "expire_reference"
	TriggerRevoke    fsm.Trigger = "revoke_reference"
	TriggerDestroy   fsm.Trigger = "destroy_reference"
)

// Machine implements §30.10.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "holder_biometric_reference",
	Doc:  "docs/phase-1/10-state-machines.md §30.10",
	States: []fsm.StateSpec[State]{
		{State: StateEnrolled, Kind: fsm.KindInitial, Doc: "Template extracted and encrypted; session pending"},
		{State: StateActive, Kind: fsm.KindIntermediate, Doc: "Usable for 1:1 holder match"},
		{State: StateSuspended, Kind: fsm.KindIntermediate, Doc: "Block suspended"},
		{State: StateExpired, Kind: fsm.KindIntermediate, Doc: "Max age reached; awaiting destruction"},
		{State: StateRevoked, Kind: fsm.KindIntermediate, Doc: "Consent or block revoked; awaiting destruction"},
		{State: StateDestroyed, Kind: fsm.KindTerminal, Doc: "Key destroyed"},
	},
	Transitions: []fsm.Transition[State]{
		{Trigger: TriggerEnroll, To: StateEnrolled, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "HolderReferenceEnrolled", Audit: "HOLDER_REFERENCE_ENROLLED"},
		{Trigger: TriggerActivate, From: []State{StateEnrolled}, To: StateActive, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "HolderReferenceActivated", Audit: "HOLDER_REFERENCE_ACTIVATED"},
		{Trigger: TriggerDiscard, From: []State{StateEnrolled}, To: StateDestroyed, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "HolderReferenceDestroyed", Audit: "HOLDER_REFERENCE_DESTROYED"},
		{Trigger: TriggerSuspend, From: []State{StateActive}, To: StateSuspended, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "HolderReferenceSuspended", Audit: "HOLDER_REFERENCE_SUSPENDED"},
		{Trigger: TriggerReinstate, From: []State{StateSuspended}, To: StateActive, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "HolderReferenceReinstated", Audit: "HOLDER_REFERENCE_REINSTATED"},
		{Trigger: TriggerExpire, From: []State{StateActive, StateSuspended}, To: StateExpired, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "HolderReferenceExpired", Audit: "HOLDER_REFERENCE_EXPIRED"},
		{Trigger: TriggerRevoke, From: []State{StateActive, StateSuspended}, To: StateRevoked, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "HolderReferenceRevoked", Audit: "HOLDER_REFERENCE_REVOKED"},
		{Trigger: TriggerDestroy, From: []State{StateExpired, StateRevoked}, To: StateDestroyed, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "HolderReferenceDestroyed", Audit: "HOLDER_REFERENCE_DESTROYED"},
	},
})

func init() {
	fsm.Register("holder_biometric_references", "state", Machine)
}
