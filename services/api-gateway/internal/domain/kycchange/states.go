// Package kycchange carries a customer's change through the system: what the
// issuer records and re-verifies, and what the platform then tells the
// institutions that relied on the old answer
// (docs/phase-1/18-kyc-change-propagation.md).
//
// It is one flow split across three records, deliberately. The issuer's own
// change ends when the successor credential exists; the platform's propagation
// starts there and the issuer never sees it, because who relied on a credential
// is not the issuer's business (§A.2 rule 5). The third record is one
// dependent's copy of the news, with its own delivery states.
//
// History is never rewritten by any of it. A change adds a block version, a
// credential and events; the older records say exactly what they said before.
package kycchange

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is a change's state in the issuer's own record (§D.1).
type State string

// The issuer's states.
const (
	StateDetected            State = "CHANGE_DETECTED"
	StateValidationPending   State = "CHANGE_VALIDATION_PENDING"
	StateRejected            State = "CHANGE_REJECTED"
	StateReverificationPend  State = "REVERIFICATION_PENDING"
	StateReverificationFail  State = "REVERIFICATION_FAILED"
	StateReverificationDone  State = "REVERIFICATION_COMPLETED"
	StateVersionCreated      State = "IDENTITY_BLOCK_VERSION_CREATED"
	StateNoReissuance        State = "NO_REISSUANCE_REQUIRED"
	StateReissuancePending   State = "CREDENTIAL_REISSUANCE_PENDING"
	StateReissuanceFailed    State = "CREDENTIAL_REISSUANCE_FAILED"
	StateNewCredentialIssued State = "NEW_CREDENTIAL_ISSUED"
)

// The issuer's triggers.
const (
	TriggerDetect        fsm.Trigger = "detect_change"
	TriggerValidate      fsm.Trigger = "start_validation"
	TriggerAccept        fsm.Trigger = "accept_change"
	TriggerReject        fsm.Trigger = "reject_change"
	TriggerReverified    fsm.Trigger = "reverification_completed"
	TriggerReverifyFail  fsm.Trigger = "reverification_failed"
	TriggerVersion       fsm.Trigger = "record_block_version"
	TriggerReissue       fsm.Trigger = "request_reissuance"
	TriggerNoReissue     fsm.Trigger = "no_reissuance_required"
	TriggerIssued        fsm.Trigger = "successor_issued"
	TriggerReissueFailed fsm.Trigger = "reissuance_failed"
	TriggerRetryReissue  fsm.Trigger = "retry_reissuance"
)

// Reason codes a change's refusals and failures carry.
const (
	ReasonChangeInProgress   = "CHANGE_IN_PROGRESS"
	ReasonChangeNotAllowed   = "CHANGE_TYPE_NOT_ALLOWED"
	ReasonChangeWithdrawn    = "CHANGE_WITHDRAWN"
	ReasonChangeRateLimited  = "CHANGE_RATE_LIMITED"
	ReasonNoClaimsNamed      = "NO_CLAIM_NAMES"
	ReasonSessionNotVerified = "REVERIFICATION_NOT_VERIFIED"
	ReasonBlockNotActive     = "BLOCK_NOT_ACTIVE"
	ReasonNotStated          = "CHANGE_REASON_REQUIRED"
)

var (
	change    = []fsm.ActorKind{fsm.ActorService}
	byIssuer  = []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorService, fsm.ActorReviewer}
	retriable = []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorGovernance}
)

// Machine implements §D. A change that cannot be validated, a re-verification
// that does not verify, and a change that touches no credential each have their
// own end: none of them is an error, and none of them leaves the block altered.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "kyc_change",
	Doc:  "docs/phase-1/18-kyc-change-propagation.md §D",
	States: []fsm.StateSpec[State]{
		{State: StateDetected, Kind: fsm.KindInitial, Doc: "A change is requested or detected"},
		{State: StateValidationPending, Kind: fsm.KindIntermediate, Doc: "Checking it is allowed, and what evidence it needs"},
		{State: StateRejected, Kind: fsm.KindTerminal, Doc: "Not allowed, withdrawn or rate-limited; nothing changed"},
		{State: StateReverificationPend, Kind: fsm.KindIntermediate, Doc: "A change-scoped CDD refresh is running"},
		{State: StateReverificationFail, Kind: fsm.KindTerminal, Doc: "The session did not verify; the block is unchanged"},
		{State: StateReverificationDone, Kind: fsm.KindIntermediate, Doc: "The session is VERIFIED"},
		{State: StateVersionCreated, Kind: fsm.KindIntermediate, Doc: "Version N+1 appended, with its changed claim names"},
		{State: StateNoReissuance, Kind: fsm.KindTerminal, Doc: "No credential carries a changed claim"},
		{State: StateReissuancePending, Kind: fsm.KindIntermediate, Doc: "Issuance jobs for the successors are running"},
		{State: StateReissuanceFailed, Kind: fsm.KindIntermediate, Doc: "A job failed; the issuer may retry"},
		{State: StateNewCredentialIssued, Kind: fsm.KindTerminal, Doc: "Successor issued and handed to propagation"},
	},
	Transitions: []fsm.Transition[State]{
		{Trigger: TriggerDetect, To: StateDetected, Actors: byIssuer,
			Event: "KYCChangeDetected", Audit: "KYC_CHANGE_DETECTED",
			Doc: "Block ACTIVE, no open change on it, and the source recorded."},
		{Trigger: TriggerValidate, From: []State{StateDetected}, To: StateValidationPending, Actors: change,
			Event: "KYCChangeValidationStarted", Audit: "KYC_CHANGE_VALIDATION_STARTED"},
		{Trigger: TriggerAccept, From: []State{StateValidationPending}, To: StateReverificationPend, Actors: change,
			Event: "KYCChangeValidated", Audit: "KYC_CHANGE_VALIDATED",
			Doc: "Creates the CDD refresh session scoped to this change."},
		{Trigger: TriggerReject, From: []State{StateDetected, StateValidationPending}, To: StateRejected,
			Actors: byIssuer, Event: "KYCChangeRejected", Audit: "KYC_CHANGE_REJECTED"},
		{Trigger: TriggerReverified, From: []State{StateReverificationPend}, To: StateReverificationDone, Actors: change,
			Event: "KYCReverificationCompleted", Audit: "KYC_REVERIFICATION_COMPLETED"},
		{Trigger: TriggerReverifyFail, From: []State{StateReverificationPend}, To: StateReverificationFail, Actors: change,
			Event: "KYCReverificationFailed", Audit: "KYC_REVERIFICATION_FAILED"},
		{Trigger: TriggerVersion, From: []State{StateReverificationDone}, To: StateVersionCreated, Actors: change,
			Event: "KYCBlockVersionCreated", Audit: "KYC_BLOCK_VERSION_CREATED"},
		{Trigger: TriggerReissue, From: []State{StateVersionCreated}, To: StateReissuancePending, Actors: change,
			Event: "KYCReissuanceRequested", Audit: "KYC_REISSUANCE_REQUESTED"},
		{Trigger: TriggerNoReissue, From: []State{StateVersionCreated}, To: StateNoReissuance, Actors: change,
			Event: "KYCChangeCompleted", Audit: "KYC_CHANGE_COMPLETED"},
		{Trigger: TriggerIssued, From: []State{StateReissuancePending}, To: StateNewCredentialIssued, Actors: change,
			Event: "KYCIdentityChanged", Audit: "KYC_IDENTITY_CHANGED",
			Doc: "The hand-off: committed with the successor and the predecessor's new status."},
		{Trigger: TriggerReissueFailed, From: []State{StateReissuancePending}, To: StateReissuanceFailed, Actors: change,
			Event: "KYCReissuanceFailed", Audit: "KYC_REISSUANCE_FAILED"},
		{Trigger: TriggerRetryReissue, From: []State{StateReissuanceFailed}, To: StateReissuancePending, Actors: retriable,
			Event: "KYCReissuanceRequested", Audit: "KYC_REISSUANCE_REQUESTED"},
	},
})

func init() {
	fsm.Register("kyc_changes", "state", Machine)
}
