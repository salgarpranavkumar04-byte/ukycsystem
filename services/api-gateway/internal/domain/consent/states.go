// Package consent records consent as a scoped, single-use, auditable artefact
// (docs/phase-1/08-consent-authorization-revocation.md §23), never as a boolean.
//
// Institutions record the onboarding types from their own channel; they are
// created GRANTED. A transfer's TRANSFER_DISCLOSURE consent is drafted by the
// platform (REQUESTED), confirmed by the holder on the platform's page
// (CAPTURED), granted only with the same transfer's holder verification
// (GRANTED), consumed once at authorization, and may be withdrawn after.
package consent

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is a consent's lifecycle, persisted in consents.state.
type State string

const (
	StateRequested State = "REQUESTED"
	StateCaptured  State = "CAPTURED"
	StateGranted   State = "GRANTED"
	StateConsumed  State = "CONSUMED"
	StateWithdrawn State = "WITHDRAWN"
	StateDenied    State = "DENIED"
	StateRevoked   State = "REVOKED"
	StateExpired   State = "EXPIRED"
)

// Type is the consent type (§23.2).
type Type string

const (
	TypeBiometricReuseEnrollment Type = "BIOMETRIC_REUSE_ENROLLMENT"
	TypeSourceDocumentFetch      Type = "SOURCE_DOCUMENT_FETCH"
	TypeBiometricAuth            Type = "BIOMETRIC_AUTH"
	TypeTransferDisclosure       Type = "TRANSFER_DISCLOSURE"
	// TypeUpdateDelivery is the holder's standing permission for the relier to
	// be given the successor of what it was shown (18 §G.3). It is off unless
	// the holder chooses it, and it is never consumed: it stands until it
	// expires or is withdrawn.
	TypeUpdateDelivery Type = "UPDATE_DELIVERY"
)

// Types lists the onboarding consent types, which an institution records.
// TRANSFER_DISCLOSURE is not among them: only the holder channel captures it.
func Types() []Type {
	return []Type{TypeBiometricAuth, TypeBiometricReuseEnrollment, TypeSourceDocumentFetch}
}

// Consumable reports whether a type is used once by a check. Enrollment
// consent is not consumed: it stands for as long as the reference it permits.
func (t Type) Consumable() bool {
	return t == TypeSourceDocumentFetch || t == TypeBiometricAuth
}

// Triggers.
const (
	TriggerGrant    fsm.Trigger = "grant_consent"
	TriggerRequest  fsm.Trigger = "request_consent"
	TriggerCapture  fsm.Trigger = "capture_consent"
	TriggerDeny     fsm.Trigger = "deny_consent"
	TriggerVerify   fsm.Trigger = "grant_captured_consent"
	TriggerConsume  fsm.Trigger = "consume_consent"
	TriggerWithdraw fsm.Trigger = "withdraw_consent"
	TriggerRevoke   fsm.Trigger = "revoke_consent"
	TriggerExpire   fsm.Trigger = "expire_consent"
)

// Machine implements docs/phase-1/10-state-machines.md §30.15.
//
// GRANTED is where an onboarding consent is created, and where a transfer
// consent arrives from CAPTURED; the kernel's re-enterable initial state allows
// both. Which rows a consent may take follows its type, and is checked where
// each is applied: only TRANSFER_DISCLOSURE is requested, captured or
// withdrawn, and the database refuses a consumed enrollment consent.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "consent",
	Doc:  "docs/phase-1/10-state-machines.md §30.15",
	States: []fsm.StateSpec[State]{
		{State: StateRequested, Kind: fsm.KindInitial, Doc: "Drafted for a validated credential; not yet confirmed"},
		{State: StateCaptured, Kind: fsm.KindIntermediate, Doc: "Confirmed by the holder on the platform's page; not yet usable"},
		{State: StateGranted, Kind: fsm.KindInitial, Reenterable: true,
			Doc: "Usable: recorded by the institution, or bound to a verified holder"},
		{State: StateConsumed, Kind: fsm.KindIntermediate, Doc: "Used once; a transfer consent may still be withdrawn"},
		{State: StateWithdrawn, Kind: fsm.KindTerminal, Doc: "Withdrawn after use"},
		{State: StateDenied, Kind: fsm.KindTerminal, Doc: "The holder declined"},
		{State: StateRevoked, Kind: fsm.KindTerminal, Doc: "Revoked before use, or its session ended"},
		{State: StateExpired, Kind: fsm.KindTerminal, Doc: "Validity elapsed before use"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerGrant, To: StateGranted,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "ConsentGranted", Audit: "CONSENT_GRANTED",
			Doc: "Onboarding types, recorded by the institution from its own channel.",
		},
		{
			Trigger: TriggerRequest, To: StateRequested,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ConsentRequested", Audit: "CONSENT_REQUESTED",
			Doc: "TRANSFER_DISCLOSURE, drafted when the transfer's credential is validated.",
		},
		{
			Trigger: TriggerCapture, From: []State{StateRequested}, To: StateCaptured,
			Actors: []fsm.ActorKind{fsm.ActorHolder},
			Event:  "ConsentCaptured", Audit: "CONSENT_CAPTURED",
			Doc: "The rendered text's digest matches the catalogue.",
		},
		{
			Trigger: TriggerDeny, From: []State{StateRequested}, To: StateDenied,
			Actors: []fsm.ActorKind{fsm.ActorHolder},
			Event:  "ConsentDenied", Audit: "CONSENT_DENIED",
		},
		{
			Trigger: TriggerVerify, From: []State{StateCaptured}, To: StateGranted,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ConsentGranted", Audit: "CONSENT_GRANTED",
			Doc: "In the same unit as the transfer's HOLDER_VERIFIED (invariant I5).",
		},
		{
			Trigger: TriggerConsume, From: []State{StateGranted}, To: StateConsumed,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ConsentConsumed", Audit: "CONSENT_CONSUMED",
		},
		{
			Trigger: TriggerWithdraw, From: []State{StateConsumed}, To: StateWithdrawn,
			Actors: []fsm.ActorKind{fsm.ActorHolder},
			Event:  "ConsentWithdrawn", Audit: "CONSENT_WITHDRAWN",
			Doc: "TRANSFER_DISCLOSURE only, from a verified holder session.",
		},
		{
			Trigger: TriggerRevoke, From: []State{StateCaptured, StateGranted}, To: StateRevoked,
			Actors: []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorService, fsm.ActorHolder},
			Event:  "ConsentRevoked", Audit: "CONSENT_REVOKED",
		},
		{
			Trigger: TriggerExpire, From: []State{StateRequested, StateCaptured, StateGranted}, To: StateExpired,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ConsentExpired", Audit: "CONSENT_EXPIRED",
		},
	},
})

func init() {
	fsm.Register("consents", "state", Machine)
}
