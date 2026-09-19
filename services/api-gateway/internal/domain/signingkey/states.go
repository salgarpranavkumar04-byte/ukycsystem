// Package signingkey implements an institution signing key's lifecycle
// (docs/phase-1/10-state-machines.md §30.2).
//
// A key is REGISTERED with its proof of possession and its institution's
// co-signature, made ACTIVE by governance, and moved out of use by rotation
// (RETIRING, then RETIRED) or by revocation. Every step is a trust-registry
// entry; the signing_keys table is a projection of those entries, and the log
// positions it records — not wall-clock times — decide which signatures a key
// could legitimately have made.
package signingkey

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is a signing key's lifecycle state, persisted in signing_keys.state.
type State string

const (
	// StateRegistered holds a submitted key awaiting governance approval.
	StateRegistered State = "REGISTERED"
	// StateActive is the institution's current key for its purpose.
	StateActive State = "ACTIVE"
	// StateRetiring has an active successor; it verifies but signs nothing new.
	StateRetiring State = "RETIRING"
	// StateRetired verifies historical signatures only.
	StateRetired State = "RETIRED"
	// StateRejected is a refused registration.
	StateRejected State = "REJECTED"
	// StateRevoked is withdrawn, with a reason and, for a compromise, the log
	// position from which its signatures are suspect.
	StateRevoked State = "REVOKED"
)

// Triggers.
const (
	TriggerRegister      fsm.Trigger = "register"
	TriggerActivate      fsm.Trigger = "activate"
	TriggerReject        fsm.Trigger = "reject"
	TriggerBeginRetiring fsm.Trigger = "begin_retiring"
	TriggerRetire        fsm.Trigger = "retire"
	TriggerRevoke        fsm.Trigger = "revoke"
)

// Machine is the validated signing-key lifecycle.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "signing_key",
	Doc:  "docs/phase-1/10-state-machines.md §30.2",
	States: []fsm.StateSpec[State]{
		{State: StateRegistered, Kind: fsm.KindInitial, Doc: "Submitted with proof of possession and institution co-signature"},
		{State: StateActive, Kind: fsm.KindIntermediate, Doc: "Current key for its purpose"},
		{State: StateRetiring, Kind: fsm.KindIntermediate, Doc: "Successor active; verifies, signs nothing new"},
		{State: StateRetired, Kind: fsm.KindIntermediate, Doc: "Verification only"},
		{State: StateRejected, Kind: fsm.KindTerminal, Doc: "Registration refused"},
		{State: StateRevoked, Kind: fsm.KindTerminal, Doc: "Withdrawn with a revocation reason"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerRegister,
			To:      StateRegistered,
			Actors:  []fsm.ActorKind{fsm.ActorInstitution},
			Event:   "SigningKeyRegistered",
			Audit:   "KEY_REGISTERED",
			Doc:     "Proof of possession, institution_admin co-signature, continuity signature when a same-purpose key is ACTIVE, unused nonce.",
		},
		{
			Trigger: TriggerActivate,
			From:    []State{StateRegistered},
			To:      StateActive,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance},
			Event:   "SigningKeyActivated",
			Audit:   "KEY_ACTIVATED",
			Doc:     "The same-purpose predecessor moves to RETIRING in the same transaction.",
		},
		{
			Trigger: TriggerReject,
			From:    []State{StateRegistered},
			To:      StateRejected,
			Actors:  []fsm.ActorKind{fsm.ActorGovernance},
			Event:   "SigningKeyRejected",
			Audit:   "KEY_REJECTED",
			Doc:     "Governance refusal, or the institution's revocation cascading to a key never activated.",
		},
		{
			Trigger: TriggerBeginRetiring,
			From:    []State{StateActive},
			To:      StateRetiring,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "SigningKeyRetiring",
			Audit:   "KEY_RETIRING",
			Doc:     "Only with its successor's activation, in the same transaction.",
		},
		{
			Trigger: TriggerRetire,
			From:    []State{StateRetiring},
			To:      StateRetired,
			Actors:  []fsm.ActorKind{fsm.ActorService},
			Event:   "SigningKeyRetired",
			Audit:   "KEY_RETIRED",
			Doc:     "Sweeper, once the grace window has elapsed.",
		},
		{
			Trigger: TriggerRevoke,
			From:    []State{StateActive, StateRetiring, StateRetired},
			To:      StateRevoked,
			Actors:  []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorGovernance},
			Event:   "SigningKeyRevoked",
			Audit:   "KEY_REVOKED",
			Doc:     "The institution with its admin co-signature, or governance declaring a compromise or revoking the institution.",
		},
	},
})

func init() {
	fsm.Register("signing_keys", "state", Machine)
}
