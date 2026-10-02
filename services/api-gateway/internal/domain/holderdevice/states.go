package holderdevice

import "ukyc/services/api-gateway/internal/kernel/fsm"

// The two machines this package owns (P2.4).
//
// A device key is a security credential, so its enrolment and its revocation
// go through the applier like every other state change in this system: the
// transition, its event and its audit record are written in one transaction.
// A holder's device being revoked is exactly the kind of act someone will
// later need to account for.

// KeyState is a device key's state.
type KeyState string

// Device key states.
const (
	KeyActive  KeyState = "ACTIVE"
	KeyRevoked KeyState = "REVOKED"
)

// ChallengeState is a device challenge's state.
type ChallengeState string

// Device challenge states.
const (
	ChallengeIssued   ChallengeState = "ISSUED"
	ChallengeRedeemed ChallengeState = "REDEEMED"
	ChallengeExpired  ChallengeState = "EXPIRED"
)

// Triggers.
const (
	TriggerEnrol     fsm.Trigger = "enrol_device"
	TriggerRevoke    fsm.Trigger = "revoke_device"
	TriggerIssue     fsm.Trigger = "issue_device_challenge"
	TriggerRedeem    fsm.Trigger = "redeem_device_challenge"
	TriggerSupersede fsm.Trigger = "supersede_device_challenge"
)

var (
	service = []fsm.ActorKind{fsm.ActorService}
	// A holder revokes their own device — a phone lost or replaced. A service
	// revokes one too, acting on a report or on the end of the credential it
	// speaks for. An institution does not: whose devices a person holds is
	// not an institution's business.
	revokers = []fsm.ActorKind{fsm.ActorHolder, fsm.ActorService}
)

// KeyMachine is a registered device key's life.
var KeyMachine = fsm.MustNew(fsm.Definition[KeyState]{
	Name: "holder_device_key",
	Doc:  "docs/phase-1/10-state-machines.md §30.22 (holder device keys, P2.4)",
	States: []fsm.StateSpec[KeyState]{
		{State: KeyActive, Kind: fsm.KindInitial, Doc: "Enrolled, and able to prove the holder is present"},
		{State: KeyRevoked, Kind: fsm.KindTerminal,
			Doc: "Withdrawn. The row stays: what it once proved stays true"},
	},
	Transitions: []fsm.Transition[KeyState]{
		{Trigger: TriggerEnrol, To: KeyActive, Actors: service,
			Event: "HolderDeviceEnrolled", Audit: "HOLDER_DEVICE_ENROLLED",
			Doc: "Only after the holder was verified by other means: a device key adds to the holder check (OD-25)."},
		{Trigger: TriggerRevoke, From: []KeyState{KeyActive}, To: KeyRevoked, Actors: revokers,
			Event: "HolderDeviceRevoked", Audit: "HOLDER_DEVICE_REVOKED",
			Doc: "A lost device, a replaced one, or the end of the credential it speaks for."},
	},
})

// ChallengeMachine is an outstanding WebAuthn challenge.
//
// Single use whichever way it goes: a challenge answered wrongly is still
// answered, and leaving it live would give an attacker unlimited attempts
// against one challenge — which is the replay protection it exists to provide.
var ChallengeMachine = fsm.MustNew(fsm.Definition[ChallengeState]{
	Name: "holder_device_challenge",
	Doc:  "docs/phase-1/10-state-machines.md §30.23 (holder device challenges, P2.4)",
	States: []fsm.StateSpec[ChallengeState]{
		{State: ChallengeIssued, Kind: fsm.KindInitial, Doc: "Answerable once, until respond_by"},
		{State: ChallengeRedeemed, Kind: fsm.KindTerminal, Doc: "Answered, rightly or wrongly"},
		{State: ChallengeExpired, Kind: fsm.KindTerminal,
			Doc: "Not answered in time, or retired by a newer challenge"},
	},
	Transitions: []fsm.Transition[ChallengeState]{
		{Trigger: TriggerIssue, To: ChallengeIssued, Actors: service,
			Event: "HolderDeviceChallengeIssued", Audit: "HOLDER_DEVICE_CHALLENGE_ISSUED"},
		{Trigger: TriggerRedeem, From: []ChallengeState{ChallengeIssued}, To: ChallengeRedeemed, Actors: service,
			Event: "HolderDeviceChallengeRedeemed", Audit: "HOLDER_DEVICE_CHALLENGE_REDEEMED"},
		{Trigger: TriggerSupersede, From: []ChallengeState{ChallengeIssued}, To: ChallengeExpired, Actors: service,
			Event: "HolderDeviceChallengeExpired", Audit: "HOLDER_DEVICE_CHALLENGE_EXPIRED",
			Doc: "Not answered in time, or retired because a newer challenge was issued."},
	},
})

func init() {
	fsm.Register("holder_device_keys", "state", KeyMachine)
	fsm.Register("holder_device_challenges", "state", ChallengeMachine)
}
