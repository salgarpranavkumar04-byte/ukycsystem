// Package transfer runs the Credential Transfer Session: a holder presenting
// Bank A's credential to Bank B (docs/phase-1/04-credential-and-presentation.md
// §15–18; 10 §30.14, §30.16, §30.17, §30.21).
//
// One package holds the transfer, its single-use codes and challenges, its
// authorization and its delivery. They change together, in units that move
// several of them at once; separate packages would have to import each other.
package transfer

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is a transfer's state, persisted in credential_transfer_sessions.state.
type State string

// Transfer states (§30.14).
const (
	StateRequested                 State = "REQUESTED"
	StateHolderEngaged             State = "HOLDER_ENGAGED"
	StateCredentialSelected        State = "CREDENTIAL_SELECTED"
	StateIssuerSignatureVerified   State = "ISSUER_SIGNATURE_VERIFIED"
	StateCredentialValidated       State = "CREDENTIAL_VALIDATED"
	StateConsentCaptured           State = "CONSENT_CAPTURED"
	StateHolderVerificationPending State = "HOLDER_VERIFICATION_PENDING"
	StateHolderVerified            State = "HOLDER_VERIFIED"
	StatePreDisclosureAccepted     State = "PRE_DISCLOSURE_ACCEPTED"
	StateAuthorized                State = "AUTHORIZED"
	StateDeliveryPending           State = "DELIVERY_PENDING"

	StateDelivered                  State = "DELIVERED"
	StateConsentDenied              State = "CONSENT_DENIED"
	StateCancelled                  State = "CANCELLED"
	StateExpired                    State = "EXPIRED"
	StateCredentialSignatureInvalid State = "CREDENTIAL_SIGNATURE_INVALID"
	StateCredentialInvalid          State = "CREDENTIAL_INVALID"
	StateCredentialRevoked          State = "CREDENTIAL_REVOKED"
	StateCredentialExpired          State = "CREDENTIAL_EXPIRED"
	StateInconclusive               State = "INCONCLUSIVE"
	StateLivenessFailed             State = "LIVENESS_FAILED"
	StateHolderMismatch             State = "HOLDER_MISMATCH"
	StatePolicyRejected             State = "POLICY_REJECTED"
	StateConsentRevoked             State = "CONSENT_REVOKED"
	StateAuthorizationRevoked       State = "AUTHORIZATION_REVOKED"
	StateDeliveryExpired            State = "DELIVERY_EXPIRED"
)

// Transfer triggers.
const (
	TriggerRequest             fsm.Trigger = "request_transfer"
	TriggerEngage              fsm.Trigger = "engage_holder"
	TriggerSelect              fsm.Trigger = "select_credential"
	TriggerSignatureVerified   fsm.Trigger = "signature_verified"
	TriggerSignatureInvalid    fsm.Trigger = "signature_invalid"
	TriggerCredentialInvalid   fsm.Trigger = "credential_invalid"
	TriggerInconclusive        fsm.Trigger = "inconclusive"
	TriggerCredentialValidated fsm.Trigger = "credential_validated"
	TriggerCredentialRevoked   fsm.Trigger = "credential_revoked"
	TriggerCredentialExpired   fsm.Trigger = "credential_expired"
	TriggerCaptureConsent      fsm.Trigger = "capture_consent"
	TriggerDenyConsent         fsm.Trigger = "deny_consent"
	TriggerIssueChallenge      fsm.Trigger = "issue_challenge"
	TriggerRecordUnknown       fsm.Trigger = "record_unknown"
	TriggerReissueChallenge    fsm.Trigger = "reissue_challenge"
	TriggerHolderVerified      fsm.Trigger = "holder_verified"
	TriggerLivenessFailed      fsm.Trigger = "liveness_failed"
	TriggerHolderMismatch      fsm.Trigger = "holder_mismatch"
	TriggerAcceptPreDisclosure fsm.Trigger = "accept_pre_disclosure"
	TriggerRejectPreDisclosure fsm.Trigger = "reject_pre_disclosure"
	TriggerRevokeConsent       fsm.Trigger = "revoke_consent"
	TriggerAuthorize           fsm.Trigger = "authorize"
	TriggerDeliveryAvailable   fsm.Trigger = "delivery_available"
	TriggerRevokeAuthorization fsm.Trigger = "revoke_authorization"
	TriggerDeliver             fsm.Trigger = "deliver"
	TriggerExpireDelivery      fsm.Trigger = "expire_delivery"
	TriggerCancel              fsm.Trigger = "cancel_transfer"
	TriggerExpire              fsm.Trigger = "expire_transfer"
)

// open are the states a transfer may be cancelled or expired from: everything
// before AUTHORIZED.
var open = []State{
	StateRequested, StateHolderEngaged, StateCredentialSelected, StateIssuerSignatureVerified, StateCredentialValidated,
	StateConsentCaptured, StateHolderVerificationPending, StateHolderVerified, StatePreDisclosureAccepted,
}

var (
	service = []fsm.ActorKind{fsm.ActorService}
	holder  = []fsm.ActorKind{fsm.ActorHolder}
)

// Machine is the validated transfer lifecycle.
//
// Event names differ from §30.14's where another aggregate changes in the same
// unit and already emits that name — the consent's ConsentCaptured, the
// delivery's DeliveryAvailable — so each event name belongs to one aggregate.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "credential_transfer",
	Doc:  "docs/phase-1/10-state-machines.md §30.14",
	States: []fsm.StateSpec[State]{
		{State: StateRequested, Kind: fsm.KindInitial, Doc: "The relier asked for claims; a request code is issued"},
		{State: StateHolderEngaged, Kind: fsm.KindIntermediate, Doc: "The holder redeemed the request code"},
		{State: StateCredentialSelected, Kind: fsm.KindIntermediate, Doc: "The holder redeemed an issuer share code"},
		{State: StateIssuerSignatureVerified, Kind: fsm.KindIntermediate, Doc: "Assertion A: authenticity VALID"},
		{State: StateCredentialValidated, Kind: fsm.KindIntermediate, Doc: "Assertion B: status, time and assurance; consent REQUESTED"},
		{State: StateConsentCaptured, Kind: fsm.KindIntermediate, Doc: "The holder confirmed the platform-rendered consent"},
		{State: StateHolderVerificationPending, Kind: fsm.KindIntermediate, Doc: "A challenge is out; a capture is awaited or being retried"},
		{State: StateHolderVerified, Kind: fsm.KindIntermediate, Doc: "Assertions C1 and C2 on one capture; consent GRANTED"},
		{State: StatePreDisclosureAccepted, Kind: fsm.KindIntermediate, Doc: "Assertion E: the relier's pre-disclosure policy accepts"},
		{State: StateAuthorized, Kind: fsm.KindIntermediate, Doc: "Re-checks passed; authorization ISSUED; consent CONSUMED; receipt signed"},
		{State: StateDeliveryPending, Kind: fsm.KindIntermediate, Doc: "A delivery is AVAILABLE for the relier to retrieve"},

		{State: StateDelivered, Kind: fsm.KindTerminal, Doc: "Claims materialised into the relier's custody"},
		{State: StateConsentDenied, Kind: fsm.KindTerminal, Doc: "The holder declined"},
		{State: StateCancelled, Kind: fsm.KindTerminal, Doc: "The holder or the relier cancelled"},
		{State: StateExpired, Kind: fsm.KindTerminal, Doc: "The transfer's time ran out"},
		{State: StateCredentialSignatureInvalid, Kind: fsm.KindTerminal, Doc: "Authenticity INVALID"},
		{State: StateCredentialInvalid, Kind: fsm.KindTerminal, Doc: "SUSPECT, suspended, superseded, another environment, or below the assurance asked"},
		{State: StateCredentialRevoked, Kind: fsm.KindTerminal, Doc: "Status REVOKED"},
		{State: StateCredentialExpired, Kind: fsm.KindTerminal, Doc: "Past valid_until"},
		{State: StateInconclusive, Kind: fsm.KindTerminal, Doc: "UNKNOWN after retries: trust data stale, holder verification unknown, reference unavailable"},
		{State: StateLivenessFailed, Kind: fsm.KindTerminal, Doc: "Liveness FAIL, or capture integrity FAIL"},
		{State: StateHolderMismatch, Kind: fsm.KindTerminal, Doc: "Liveness PASS, holder match FAIL"},
		{State: StatePolicyRejected, Kind: fsm.KindTerminal, Doc: "The relier's pre-disclosure policy rejected"},
		{State: StateConsentRevoked, Kind: fsm.KindTerminal, Doc: "The holder revoked consent before authorization"},
		{State: StateAuthorizationRevoked, Kind: fsm.KindTerminal, Doc: "A re-check failed after authorization"},
		{State: StateDeliveryExpired, Kind: fsm.KindTerminal, Doc: "The authorization expired before retrieval"},
	},
	Transitions: []fsm.Transition[State]{
		{Trigger: TriggerRequest, To: StateRequested, Actors: []fsm.ActorKind{fsm.ActorRelier},
			Event: "TransferRequested", Audit: "TRANSFER_REQUESTED",
			Doc: "Relier ACTIVE and can_rely; purpose allowed; claims valid; rp_nonce unused by this relier."},
		{Trigger: TriggerEngage, From: []State{StateRequested}, To: StateHolderEngaged, Actors: holder,
			Event: "TransferHolderEngaged", Audit: "TRANSFER_HOLDER_ENGAGED", Doc: "Request code redeemed; holder session ENGAGED."},
		{Trigger: TriggerSelect, From: []State{StateHolderEngaged}, To: StateCredentialSelected, Actors: holder,
			Event: "TransferCredentialSelected", Audit: "TRANSFER_CREDENTIAL_SELECTED",
			Doc: "Share code redeemed; issuer ACTIVE and can_issue; credential bound to a holder; lineage not throttled."},
		{Trigger: TriggerSignatureVerified, From: []State{StateCredentialSelected}, To: StateIssuerSignatureVerified, Actors: service,
			Event: "SignatureVerificationCompleted", Audit: "SIGNATURE_VERIFICATION_COMPLETED"},
		{Trigger: TriggerSignatureInvalid, From: []State{StateCredentialSelected}, To: StateCredentialSignatureInvalid, Actors: service,
			Event: "TransferRejected", Audit: "TRANSFER_REJECTED"},
		{Trigger: TriggerCredentialInvalid, From: []State{StateCredentialSelected, StateIssuerSignatureVerified, StatePreDisclosureAccepted},
			To: StateCredentialInvalid, Actors: service, Event: "TransferRejected", Audit: "TRANSFER_REJECTED",
			Doc: "SUSPECT or another environment at selection; suspended, superseded or below assurance at validation; any of these at the re-check."},
		{Trigger: TriggerInconclusive, From: []State{StateCredentialSelected, StateIssuerSignatureVerified, StateHolderVerificationPending},
			To: StateInconclusive, Actors: service, Event: "TransferInconclusive", Audit: "TRANSFER_INCONCLUSIVE"},
		{Trigger: TriggerCredentialValidated, From: []State{StateIssuerSignatureVerified}, To: StateCredentialValidated, Actors: service,
			Event: "TransferCredentialValidated", Audit: "TRANSFER_CREDENTIAL_VALIDATED", Doc: "Consent artefact REQUESTED in the same unit."},
		{Trigger: TriggerCredentialRevoked, From: []State{StateIssuerSignatureVerified, StatePreDisclosureAccepted}, To: StateCredentialRevoked,
			Actors: service, Event: "TransferRejected", Audit: "TRANSFER_REJECTED"},
		{Trigger: TriggerCredentialExpired, From: []State{StateIssuerSignatureVerified, StatePreDisclosureAccepted}, To: StateCredentialExpired,
			Actors: service, Event: "TransferRejected", Audit: "TRANSFER_REJECTED"},
		{Trigger: TriggerCaptureConsent, From: []State{StateCredentialValidated}, To: StateConsentCaptured, Actors: holder,
			Event: "TransferConsentCaptured", Audit: "TRANSFER_CONSENT_CAPTURED", Doc: "The rendered text's digest matches the catalogue."},
		{Trigger: TriggerDenyConsent, From: []State{StateCredentialValidated}, To: StateConsentDenied, Actors: holder,
			Event: "TransferConsentDenied", Audit: "TRANSFER_CONSENT_DENIED"},
		{Trigger: TriggerIssueChallenge, From: []State{StateConsentCaptured}, To: StateHolderVerificationPending, Actors: holder,
			Event: "HolderVerificationChallengeIssued", Audit: "HOLDER_CHALLENGE_ISSUED", Doc: "Attempts below the cap; lineage not throttled."},
		{Trigger: TriggerRecordUnknown, From: []State{StateHolderVerificationPending}, To: StateHolderVerificationPending, Actors: service,
			Event: "HolderVerificationRetry", Audit: "HOLDER_VERIFICATION_RETRY", Doc: "Liveness or match UNKNOWN; an attempt is spent."},
		{Trigger: TriggerReissueChallenge, From: []State{StateHolderVerificationPending}, To: StateHolderVerificationPending, Actors: holder,
			Event: "HolderVerificationChallengeReissued", Audit: "HOLDER_CHALLENGE_REISSUED", Doc: "A new challenge after an UNKNOWN attempt."},
		{Trigger: TriggerHolderVerified, From: []State{StateHolderVerificationPending}, To: StateHolderVerified, Actors: service,
			Event: "HolderVerified", Audit: "HOLDER_VERIFIED",
			Doc: "Liveness and holder match PASS on one capture and challenge; consent GRANTED in the same unit (I5)."},
		{Trigger: TriggerLivenessFailed, From: []State{StateHolderVerificationPending}, To: StateLivenessFailed, Actors: service,
			Event: "TransferRejected", Audit: "TRANSFER_LIVENESS_FAILED"},
		{Trigger: TriggerHolderMismatch, From: []State{StateHolderVerificationPending}, To: StateHolderMismatch, Actors: service,
			Event: "TransferRejected", Audit: "TRANSFER_HOLDER_MISMATCH"},
		{Trigger: TriggerAcceptPreDisclosure, From: []State{StateHolderVerified}, To: StatePreDisclosureAccepted, Actors: service,
			Event: "TransferPreDisclosureAccepted", Audit: "TRANSFER_PRE_DISCLOSURE_ACCEPTED"},
		{Trigger: TriggerRejectPreDisclosure, From: []State{StateHolderVerified}, To: StatePolicyRejected, Actors: service,
			Event: "TransferRejected", Audit: "TRANSFER_POLICY_REJECTED"},
		{Trigger: TriggerRevokeConsent, From: []State{StateHolderVerified, StatePreDisclosureAccepted}, To: StateConsentRevoked,
			Actors: []fsm.ActorKind{fsm.ActorHolder, fsm.ActorService},
			Event:  "TransferConsentRevoked", Audit: "TRANSFER_CONSENT_REVOKED",
			Doc: "The holder takes it back, or §15.7's re-check finds it gone — a consent may end by paths " +
				"the transfer does not see, and the transfer must be able to follow it here."},
		{Trigger: TriggerAuthorize, From: []State{StatePreDisclosureAccepted}, To: StateAuthorized, Actors: service,
			Event: "TransferAuthorized", Audit: "TRANSFER_AUTHORIZED",
			Doc: "Re-checks pass; presentation receipt signed; authorization ISSUED and consent CONSUMED in the same unit."},
		{Trigger: TriggerDeliveryAvailable, From: []State{StateAuthorized}, To: StateDeliveryPending, Actors: service,
			Event: "TransferDeliveryPending", Audit: "TRANSFER_DELIVERY_PENDING"},
		{Trigger: TriggerRevokeAuthorization, From: []State{StateAuthorized, StateDeliveryPending}, To: StateAuthorizationRevoked, Actors: service,
			Event: "TransferAuthorizationRevoked", Audit: "TRANSFER_AUTHORIZATION_REVOKED"},
		{Trigger: TriggerDeliver, From: []State{StateDeliveryPending}, To: StateDelivered, Actors: service,
			Event: "TransferDelivered", Audit: "TRANSFER_DELIVERED", Doc: "On the relier's retrieval, after the release re-checks."},
		{Trigger: TriggerExpireDelivery, From: []State{StateDeliveryPending}, To: StateDeliveryExpired, Actors: service,
			Event: "TransferDeliveryExpired", Audit: "TRANSFER_DELIVERY_EXPIRED"},
		{Trigger: TriggerCancel, From: open, To: StateCancelled, Actors: []fsm.ActorKind{fsm.ActorHolder, fsm.ActorRelier},
			Event: "TransferCancelled", Audit: "TRANSFER_CANCELLED"},
		{Trigger: TriggerExpire, From: open, To: StateExpired, Actors: service,
			Event: "TransferExpired", Audit: "TRANSFER_EXPIRED"},
	},
})

// TokenState is a single-use token's state (§30.21): request codes, share
// codes and capture challenges.
type TokenState string

// Token states.
const (
	TokenIssued   TokenState = "ISSUED"
	TokenRedeemed TokenState = "REDEEMED"
	TokenExpired  TokenState = "EXPIRED"
	TokenRevoked  TokenState = "REVOKED"
)

// Token triggers.
const (
	TriggerIssueToken  fsm.Trigger = "issue_token"
	TriggerRedeemToken fsm.Trigger = "redeem_token"
	TriggerExpireToken fsm.Trigger = "expire_token"
	TriggerRevokeToken fsm.Trigger = "revoke_token"
)

// tokenMachine is §30.21 for one kind of token: who may issue it, who may
// redeem it, who may revoke it.
func tokenMachine(name, doc string, issuers, redeemers, revokers []fsm.ActorKind) *fsm.Machine[TokenState] {
	return fsm.MustNew(fsm.Definition[TokenState]{
		Name: name,
		Doc:  "docs/phase-1/10-state-machines.md §30.21 (" + doc + ")",
		States: []fsm.StateSpec[TokenState]{
			{State: TokenIssued, Kind: fsm.KindInitial, Doc: "Usable once until expires_at"},
			{State: TokenRedeemed, Kind: fsm.KindTerminal, Doc: "Used"},
			{State: TokenExpired, Kind: fsm.KindTerminal, Doc: "Not used in time"},
			{State: TokenRevoked, Kind: fsm.KindTerminal, Doc: "Cancelled with its transfer, or by its issuer"},
		},
		Transitions: []fsm.Transition[TokenState]{
			{Trigger: TriggerIssueToken, To: TokenIssued, Actors: issuers, Event: "TokenIssued", Audit: "TOKEN_ISSUED"},
			{Trigger: TriggerRedeemToken, From: []TokenState{TokenIssued}, To: TokenRedeemed, Actors: redeemers,
				Event: "TokenRedeemed", Audit: "TOKEN_REDEEMED", Doc: "Atomic with the transition that consumes it."},
			{Trigger: TriggerExpireToken, From: []TokenState{TokenIssued}, To: TokenExpired, Actors: service,
				Event: "TokenExpired", Audit: "TOKEN_EXPIRED"},
			{Trigger: TriggerRevokeToken, From: []TokenState{TokenIssued}, To: TokenRevoked, Actors: revokers,
				Event: "TokenRevoked", Audit: "TOKEN_REVOKED"},
		},
	})
}

// The token machines.
var (
	RequestCodeMachine = tokenMachine("request_code", "request codes",
		[]fsm.ActorKind{fsm.ActorRelier}, []fsm.ActorKind{fsm.ActorHolder}, service)
	ShareCodeMachine = tokenMachine("share_code", "share codes",
		[]fsm.ActorKind{fsm.ActorIssuer}, []fsm.ActorKind{fsm.ActorHolder}, []fsm.ActorKind{fsm.ActorService, fsm.ActorIssuer})
	ChallengeMachine = tokenMachine("capture_challenge", "capture challenges",
		service, service, service)
)

// AuthorizationState is an authorization's state (§30.16).
type AuthorizationState string

// Authorization states.
const (
	AuthorizationIssued      AuthorizationState = "ISSUED"
	AuthorizationExercised   AuthorizationState = "EXERCISED"
	AuthorizationExpired     AuthorizationState = "EXPIRED"
	AuthorizationInvalidated AuthorizationState = "INVALIDATED"
)

// Authorization triggers.
const (
	TriggerIssueAuthorization      fsm.Trigger = "issue_authorization"
	TriggerExerciseAuthorization   fsm.Trigger = "exercise_authorization"
	TriggerExpireAuthorization     fsm.Trigger = "expire_authorization"
	TriggerInvalidateAuthorization fsm.Trigger = "invalidate_authorization"
)

// AuthorizationMachine is the validated authorization lifecycle.
var AuthorizationMachine = fsm.MustNew(fsm.Definition[AuthorizationState]{
	Name: "authorization",
	Doc:  "docs/phase-1/10-state-machines.md §30.16",
	States: []fsm.StateSpec[AuthorizationState]{
		{State: AuthorizationIssued, Kind: fsm.KindInitial, Doc: "Permission to materialise these claims to this audience"},
		{State: AuthorizationExercised, Kind: fsm.KindTerminal, Doc: "The delivery was materialised"},
		{State: AuthorizationExpired, Kind: fsm.KindTerminal, Doc: "Not exercised in time"},
		{State: AuthorizationInvalidated, Kind: fsm.KindTerminal, Doc: "A credential, consent, key or institution condition changed"},
	},
	Transitions: []fsm.Transition[AuthorizationState]{
		{Trigger: TriggerIssueAuthorization, To: AuthorizationIssued, Actors: service,
			Event: "AuthorizationIssued", Audit: "AUTHORIZATION_ISSUED", Doc: "Consent GRANTED; re-checks pass."},
		{Trigger: TriggerExerciseAuthorization, From: []AuthorizationState{AuthorizationIssued}, To: AuthorizationExercised, Actors: service,
			Event: "AuthorizationExercised", Audit: "AUTHORIZATION_EXERCISED"},
		{Trigger: TriggerExpireAuthorization, From: []AuthorizationState{AuthorizationIssued}, To: AuthorizationExpired, Actors: service,
			Event: "AuthorizationExpired", Audit: "AUTHORIZATION_EXPIRED"},
		{Trigger: TriggerInvalidateAuthorization, From: []AuthorizationState{AuthorizationIssued}, To: AuthorizationInvalidated, Actors: service,
			Event: "AuthorizationInvalidated", Audit: "AUTHORIZATION_INVALIDATED"},
	},
})

// DeliveryState is a delivery's state (§30.17).
type DeliveryState string

// Delivery states.
const (
	DeliveryAvailable    DeliveryState = "AVAILABLE"
	DeliveryMaterialized DeliveryState = "MATERIALIZED"
	DeliveryExpired      DeliveryState = "EXPIRED"
	DeliveryRevoked      DeliveryState = "REVOKED"
)

// Delivery triggers.
const (
	TriggerMakeAvailable fsm.Trigger = "make_available"
	TriggerMaterialize   fsm.Trigger = "materialize"
	TriggerExpireDeliv   fsm.Trigger = "expire_delivery_record"
	TriggerRevokeDeliv   fsm.Trigger = "revoke_delivery"
)

// DeliveryMachine is the validated delivery lifecycle.
var DeliveryMachine = fsm.MustNew(fsm.Definition[DeliveryState]{
	Name: "delivery",
	Doc:  "docs/phase-1/10-state-machines.md §30.17",
	States: []fsm.StateSpec[DeliveryState]{
		{State: DeliveryAvailable, Kind: fsm.KindInitial, Doc: "Ready for the relier to retrieve"},
		{State: DeliveryMaterialized, Kind: fsm.KindTerminal, Doc: "Claims re-encrypted into the relier's custody"},
		{State: DeliveryExpired, Kind: fsm.KindTerminal, Doc: "The authorization expired"},
		{State: DeliveryRevoked, Kind: fsm.KindTerminal, Doc: "A release re-check failed, or consent was withdrawn"},
	},
	Transitions: []fsm.Transition[DeliveryState]{
		{Trigger: TriggerMakeAvailable, To: DeliveryAvailable, Actors: service, Event: "DeliveryAvailable", Audit: "DELIVERY_AVAILABLE"},
		{Trigger: TriggerMaterialize, From: []DeliveryState{DeliveryAvailable}, To: DeliveryMaterialized, Actors: service,
			Event: "DeliveryMaterialized", Audit: "DELIVERY_MATERIALIZED", Doc: "The release re-checks (EP6) pass."},
		{Trigger: TriggerExpireDeliv, From: []DeliveryState{DeliveryAvailable}, To: DeliveryExpired, Actors: service,
			Event: "DeliveryExpired", Audit: "DELIVERY_EXPIRED"},
		{Trigger: TriggerRevokeDeliv, From: []DeliveryState{DeliveryAvailable}, To: DeliveryRevoked, Actors: service,
			Event: "DeliveryRevoked", Audit: "DELIVERY_REVOKED"},
	},
})

func init() {
	fsm.Register("credential_transfer_sessions", "state", Machine)
	fsm.Register("request_codes", "state", RequestCodeMachine)
	fsm.Register("share_codes", "state", ShareCodeMachine)
	fsm.Register("capture_challenges", "state", ChallengeMachine)
	fsm.Register("authorizations", "state", AuthorizationMachine)
	fsm.Register("deliveries", "state", DeliveryMachine)
}
