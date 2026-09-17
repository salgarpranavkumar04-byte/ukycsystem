// Package consent records consent as a scoped, single-use, auditable artefact
// (docs/phase-1/08-consent-authorization-revocation.md §23), never as a boolean.
//
// Phase 1A implements the institution-asserted onboarding types only. The
// transfer disclosure consent — REQUESTED, CAPTURED, DENIED, WITHDRAWN, and the
// binding to a verified holder — is Phase 1B.
package consent

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is a consent's lifecycle, persisted in consents.state.
type State string

const (
	StateGranted  State = "GRANTED"
	StateConsumed State = "CONSUMED"
	StateRevoked  State = "REVOKED"
	StateExpired  State = "EXPIRED"
)

// Type is the consent type (§23.2).
type Type string

const (
	TypeBiometricReuseEnrollment Type = "BIOMETRIC_REUSE_ENROLLMENT"
	TypeSourceDocumentFetch      Type = "SOURCE_DOCUMENT_FETCH"
	TypeBiometricAuth            Type = "BIOMETRIC_AUTH"
)

// Types lists the Phase 1A consent types.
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
	TriggerGrant   fsm.Trigger = "grant_consent"
	TriggerConsume fsm.Trigger = "consume_consent"
	TriggerRevoke  fsm.Trigger = "revoke_consent"
	TriggerExpire  fsm.Trigger = "expire_consent"
)

// Machine implements the onboarding rows of docs/phase-1/10-state-machines.md
// §30.15. CONSUMED is terminal here because onboarding consents cannot be
// withdrawn after use; Phase 1B's withdrawal makes it intermediate.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "consent",
	Doc:  "docs/phase-1/10-state-machines.md §30.15 (onboarding types)",
	States: []fsm.StateSpec[State]{
		{State: StateGranted, Kind: fsm.KindInitial, Doc: "Recorded by the institution from its channel; usable"},
		{State: StateConsumed, Kind: fsm.KindTerminal, Doc: "Used once by the check it permitted"},
		{State: StateRevoked, Kind: fsm.KindTerminal, Doc: "Revoked before use, or session ended"},
		{State: StateExpired, Kind: fsm.KindTerminal, Doc: "Validity elapsed"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerGrant, To: StateGranted,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "ConsentGranted", Audit: "CONSENT_GRANTED",
		},
		{
			Trigger: TriggerConsume, From: []State{StateGranted}, To: StateConsumed,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ConsentConsumed", Audit: "CONSENT_CONSUMED",
		},
		{
			Trigger: TriggerRevoke, From: []State{StateGranted}, To: StateRevoked,
			Actors: []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorService},
			Event:  "ConsentRevoked", Audit: "CONSENT_REVOKED",
		},
		{
			Trigger: TriggerExpire, From: []State{StateGranted}, To: StateExpired,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ConsentExpired", Audit: "CONSENT_EXPIRED",
		},
	},
})

func init() {
	fsm.Register("consents", "state", Machine)
}
