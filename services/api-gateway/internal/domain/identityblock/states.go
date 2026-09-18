// Package identityblock is the owning institution's versioned, encrypted
// identity anchor for one customer
// (docs/phase-1/02-identity-blocks-and-reliance-graph.md §7).
//
// A block is not a credential, not a document store and not a biometric store,
// and it never leaves its institution. Claims are an envelope under the owner's
// pii key; the only thing about a customer stored in the clear is which claims
// exist. A refresh appends an immutable version; there is no UPDATED state.
package identityblock

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is the block lifecycle, persisted in identity_blocks.state.
type State string

const (
	StateProvisional State = "PROVISIONAL"
	StateActive      State = "ACTIVE"
	StateSuspended   State = "SUSPENDED"
	StateClosed      State = "CLOSED"
	StateRevoked     State = "REVOKED"
	StateArchived    State = "ARCHIVED"
	StateDiscarded   State = "DISCARDED"
	StatePurged      State = "PURGED"
)

// Triggers.
const (
	TriggerProvision     fsm.Trigger = "provision_block"
	TriggerReserve       fsm.Trigger = "reserve_subject"
	TriggerActivate      fsm.Trigger = "activate_block"
	TriggerDiscard       fsm.Trigger = "discard_block"
	TriggerAppendVersion fsm.Trigger = "append_block_version"
	TriggerSuspend       fsm.Trigger = "suspend_block"
	TriggerReinstate     fsm.Trigger = "reinstate_block"
	TriggerClose         fsm.Trigger = "close_block"
	TriggerRevoke        fsm.Trigger = "revoke_block"
	TriggerArchive       fsm.Trigger = "archive_block"
	TriggerPurge         fsm.Trigger = "purge_block"
)

// Machine implements docs/phase-1/10-state-machines.md §30.9.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "identity_block",
	Doc:  "docs/phase-1/10-state-machines.md §30.9",
	States: []fsm.StateSpec[State]{
		{State: StateProvisional, Kind: fsm.KindInitial, Doc: "Created with a session; not usable"},
		{State: StateActive, Kind: fsm.KindIntermediate, Doc: "Operational; versions appended on CDD refresh"},
		{State: StateSuspended, Kind: fsm.KindIntermediate, Doc: "Under investigation"},
		{State: StateClosed, Kind: fsm.KindIntermediate, Doc: "Relationship ended normally"},
		{State: StateRevoked, Kind: fsm.KindIntermediate, Doc: "Identity invalid or fraud"},
		{State: StateArchived, Kind: fsm.KindIntermediate, Doc: "No operational use; retained"},
		{State: StateDiscarded, Kind: fsm.KindTerminal, Doc: "Provisional block of a failed session"},
		{State: StatePurged, Kind: fsm.KindTerminal, Doc: "Retention elapsed; encrypted claims shredded"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerProvision, To: StateProvisional,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "IdentityBlockProvisioned", Audit: "IDENTITY_BLOCK_PROVISIONED",
		},
		{
			// The session's duplicate check claims the person for this block
			// before anything is decided, so two sessions for one person cannot
			// both be verified (§7.2, "Subject reservation"). The block stays
			// PROVISIONAL; what changes is that it now holds the lookup index.
			Trigger: TriggerReserve, From: []State{StateProvisional}, To: StateProvisional,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "IdentityBlockSubjectReserved", Audit: "IDENTITY_BLOCK_SUBJECT_RESERVED",
		},
		{
			Trigger: TriggerActivate, From: []State{StateProvisional}, To: StateActive,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "IdentityBlockActivated", Audit: "IDENTITY_BLOCK_ACTIVATED",
		},
		{
			Trigger: TriggerDiscard, From: []State{StateProvisional}, To: StateDiscarded,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "IdentityBlockDiscarded", Audit: "IDENTITY_BLOCK_DISCARDED",
		},
		{
			// A refresh is a transition that stays in ACTIVE: the block changes
			// version, not state (§7.3).
			Trigger: TriggerAppendVersion, From: []State{StateActive}, To: StateActive,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "IdentityBlockVersionAppended", Audit: "IDENTITY_BLOCK_VERSION_APPENDED",
		},
		{
			Trigger: TriggerSuspend, From: []State{StateActive}, To: StateSuspended,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "IdentityBlockSuspended", Audit: "IDENTITY_BLOCK_SUSPENDED",
		},
		{
			Trigger: TriggerReinstate, From: []State{StateSuspended}, To: StateActive,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "IdentityBlockReinstated", Audit: "IDENTITY_BLOCK_REINSTATED",
		},
		{
			Trigger: TriggerClose, From: []State{StateActive, StateSuspended}, To: StateClosed,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "IdentityBlockClosed", Audit: "IDENTITY_BLOCK_CLOSED",
		},
		{
			Trigger: TriggerRevoke, From: []State{StateActive, StateSuspended}, To: StateRevoked,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "IdentityBlockRevoked", Audit: "IDENTITY_BLOCK_REVOKED",
		},
		{
			Trigger: TriggerArchive, From: []State{StateClosed, StateRevoked}, To: StateArchived,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "IdentityBlockArchived", Audit: "IDENTITY_BLOCK_ARCHIVED",
		},
		{
			Trigger: TriggerPurge, From: []State{StateArchived}, To: StatePurged,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "IdentityBlockPurged", Audit: "IDENTITY_BLOCK_PURGED",
		},
	},
})

func init() {
	fsm.Register("identity_blocks", "state", Machine)
}
