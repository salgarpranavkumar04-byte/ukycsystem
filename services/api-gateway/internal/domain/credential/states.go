// Package credential issues PortableCredentials and keeps their status
// (docs/phase-1/04-credential-and-presentation.md §14; 10 §30.12, §30.13).
//
// Two records make one credential. The IssuerCredentialRecord is Bank A's own
// account of why it issued — score, decision, block, session — and never
// leaves Bank A. The PortableCredential is the signed, immutable artefact a
// relying party verifies: claims as salted commitments, methods and assurance,
// and nothing that would make a global score or a cross-bank correlator.
package credential

import "ukyc/services/api-gateway/internal/kernel/fsm"

// JobState is an issuance job's state, persisted in issuance_jobs.state.
type JobState string

// Issuance job states (§30.12).
const (
	JobRequested        JobState = "REQUESTED"
	JobPayloadAssembled JobState = "PAYLOAD_ASSEMBLED"
	JobSignaturePending JobState = "SIGNATURE_PENDING"
	JobReceiptPending   JobState = "RECEIPT_PENDING"
	JobCompleted        JobState = "COMPLETED"
	JobFailed           JobState = "FAILED"
	JobCancelled        JobState = "CANCELLED"
)

// Issuance job triggers.
const (
	TriggerRequest  fsm.Trigger = "request"
	TriggerAssemble fsm.Trigger = "assemble"
	TriggerDispatch fsm.Trigger = "dispatch"
	TriggerSigned   fsm.Trigger = "signed"
	TriggerComplete fsm.Trigger = "complete"
	TriggerFail     fsm.Trigger = "fail"
	TriggerCancel   fsm.Trigger = "cancel"
)

// JobMachine is the validated issuance job lifecycle.
var JobMachine = fsm.MustNew(fsm.Definition[JobState]{
	Name: "issuance_job",
	Doc:  "docs/phase-1/10-state-machines.md §30.12",
	States: []fsm.StateSpec[JobState]{
		{State: JobRequested, Kind: fsm.KindInitial, Doc: "Issuance requested for a block version"},
		{State: JobPayloadAssembled, Kind: fsm.KindIntermediate, Doc: "Claims chosen; commitments, disclosures, status index and signing object ready"},
		{State: JobSignaturePending, Kind: fsm.KindIntermediate, Doc: "Sent, or retrying, to the institution's signing agent"},
		{State: JobReceiptPending, Kind: fsm.KindIntermediate, Doc: "Signed; awaiting the transparency receipt"},
		{State: JobCompleted, Kind: fsm.KindTerminal, Doc: "Credential inserted as ACTIVE"},
		{State: JobFailed, Kind: fsm.KindTerminal, Doc: "Non-retryable failure or retry budget exhausted"},
		{State: JobCancelled, Kind: fsm.KindTerminal, Doc: "Cancelled before signing"},
	},
	Transitions: []fsm.Transition[JobState]{
		{Trigger: TriggerRequest, To: JobRequested, Actors: []fsm.ActorKind{fsm.ActorService, fsm.ActorIssuer},
			Event: "IssuanceRequested", Audit: "ISSUANCE_REQUESTED",
			Doc: "Block ACTIVE; issuer ACTIVE and can_issue; holder reference ACTIVE when policy requires holder binding."},
		{Trigger: TriggerAssemble, From: []JobState{JobRequested}, To: JobPayloadAssembled, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "IssuancePayloadAssembled", Audit: "ISSUANCE_PAYLOAD_ASSEMBLED",
			Doc: "Block still ACTIVE; an ACTIVE credential_signing key exists."},
		{Trigger: TriggerDispatch, From: []JobState{JobPayloadAssembled}, To: JobSignaturePending, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "IssuanceSignatureRequested", Audit: "ISSUANCE_SIGNATURE_REQUESTED"},
		{Trigger: TriggerSigned, From: []JobState{JobSignaturePending}, To: JobReceiptPending, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "CredentialSigned", Audit: "CREDENTIAL_SIGNED",
			Doc: "The signature verifies under the registry key, which is still ACTIVE."},
		{Trigger: TriggerComplete, From: []JobState{JobReceiptPending}, To: JobCompleted, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "IssuanceCompleted", Audit: "ISSUANCE_COMPLETED",
			Doc: "Receipt valid; key not revoked at the receipt's log_seq; block still ACTIVE."},
		{Trigger: TriggerFail, From: []JobState{JobRequested, JobPayloadAssembled, JobSignaturePending, JobReceiptPending}, To: JobFailed,
			Actors: []fsm.ActorKind{fsm.ActorService}, Event: "IssuanceFailed", Audit: "ISSUANCE_FAILED",
			Doc: "Releases the status index; a signature already made is recorded for reconciliation."},
		{Trigger: TriggerCancel, From: []JobState{JobRequested, JobPayloadAssembled}, To: JobCancelled,
			Actors: []fsm.ActorKind{fsm.ActorService, fsm.ActorIssuer}, Event: "IssuanceCancelled", Audit: "ISSUANCE_CANCELLED",
			Doc: "Only before dispatch to the agent."},
	},
})

// State is a credential's status, persisted in credentials.state as a
// projection of credential_status_events.
type State string

// Credential states (§30.13).
const (
	StateActive     State = "ACTIVE"
	StateSuspended  State = "SUSPENDED"
	StateSuperseded State = "SUPERSEDED"
	StateExpired    State = "EXPIRED"
	StateRevoked    State = "REVOKED"
)

// Credential triggers.
const (
	TriggerIssue     fsm.Trigger = "issue"
	TriggerSuspend   fsm.Trigger = "suspend"
	TriggerReinstate fsm.Trigger = "reinstate"
	TriggerRevoke    fsm.Trigger = "revoke"
	TriggerSupersede fsm.Trigger = "supersede"
	TriggerExpire    fsm.Trigger = "expire"
)

// Machine is the validated credential lifecycle.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "credential",
	Doc:  "docs/phase-1/10-state-machines.md §30.13",
	States: []fsm.StateSpec[State]{
		// Created ACTIVE, and reinstated to ACTIVE: the one place the design
		// returns to a creation state.
		{State: StateActive, Kind: fsm.KindInitial, Reenterable: true, Doc: "Presentable, subject to time validity"},
		{State: StateSuspended, Kind: fsm.KindIntermediate, Doc: "Temporarily not presentable"},
		{State: StateSuperseded, Kind: fsm.KindIntermediate, Doc: "Replaced by a newer credential in the lineage"},
		{State: StateExpired, Kind: fsm.KindIntermediate, Doc: "Past valid_until; time enforces, the event informs"},
		{State: StateRevoked, Kind: fsm.KindTerminal, Doc: "Permanently not presentable"},
	},
	Transitions: []fsm.Transition[State]{
		{Trigger: TriggerIssue, To: StateActive, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "CredentialIssued", Audit: "CREDENTIAL_ISSUED", Doc: "Only from an issuance job, with signature and receipt (invariant I1)."},
		{Trigger: TriggerSuspend, From: []State{StateActive}, To: StateSuspended, Actors: []fsm.ActorKind{fsm.ActorIssuer, fsm.ActorService},
			Event: "CredentialSuspended", Audit: "CREDENTIAL_SUSPENDED"},
		{Trigger: TriggerReinstate, From: []State{StateSuspended}, To: StateActive, Actors: []fsm.ActorKind{fsm.ActorIssuer, fsm.ActorService},
			Event: "CredentialReinstated", Audit: "CREDENTIAL_REINSTATED", Doc: "Before valid_until, with the block ACTIVE."},
		{Trigger: TriggerRevoke, From: []State{StateActive, StateSuspended, StateSuperseded, StateExpired}, To: StateRevoked,
			Actors: []fsm.ActorKind{fsm.ActorIssuer, fsm.ActorService}, Event: "CredentialRevoked", Audit: "CREDENTIAL_REVOKED"},
		{Trigger: TriggerSupersede, From: []State{StateActive, StateSuspended}, To: StateSuperseded, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "CredentialSuperseded", Audit: "CREDENTIAL_SUPERSEDED", Doc: "A successor in the lineage completed."},
		{Trigger: TriggerExpire, From: []State{StateActive, StateSuspended}, To: StateExpired, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "CredentialExpired", Audit: "CREDENTIAL_EXPIRED"},
	},
})

func init() {
	fsm.Register("issuance_jobs", "state", JobMachine)
	fsm.Register("credentials", "state", Machine)
}
