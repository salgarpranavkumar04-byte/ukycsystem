// Package ovd holds officially valid documents: what an institution verified,
// and separately, where the original bytes are.
//
// The baseline had one document lifecycle that mixed three concerns —
// verifying a document, signing it and purging its bytes. They have different
// owners and different lifetimes, so they are two aggregates here
// (docs/phase-1/03-verification-ovd-evidence.md §12.1):
//
//   - An OVD Record answers "did this institution verify this document, with
//     what result, and which normalised claims?"
//   - Raw Document Material answers "where are the original bytes, under what
//     key, until when must they be kept, and have they been destroyed?"
//
// Purging the bytes changes nothing about the record. The institution still
// verified the document; it just no longer holds the scan.
package ovd

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is the OVD Record lifecycle, persisted in ovd_records.state.
type State string

const (
	StateReceived      State = "RECEIVED"
	StateVerifying     State = "VERIFYING"
	StateVerified      State = "VERIFIED"
	StateInconclusive  State = "INCONCLUSIVE"
	StateRejected      State = "REJECTED"
	StateDiscarded     State = "DISCARDED"
	StateExpired       State = "EXPIRED"
	StateSourceRevoked State = "SOURCE_REVOKED"
	StateSuperseded    State = "SUPERSEDED"
)

// OVD Record triggers.
const (
	TriggerReceive       fsm.Trigger = "receive"
	TriggerStartVerify   fsm.Trigger = "start_verification"
	TriggerVerified      fsm.Trigger = "mark_verified"
	TriggerRejected      fsm.Trigger = "mark_rejected"
	TriggerInconclusive  fsm.Trigger = "mark_inconclusive"
	TriggerReverify      fsm.Trigger = "request_reverification"
	TriggerDiscard       fsm.Trigger = "discard"
	TriggerExpire        fsm.Trigger = "expire_document"
	TriggerSourceRevoked fsm.Trigger = "source_revoked"
	TriggerSupersede     fsm.Trigger = "supersede_document"
)

// RecordMachine implements docs/phase-1/10-state-machines.md §30.7.
var RecordMachine = fsm.MustNew(fsm.Definition[State]{
	Name: "ovd_record",
	Doc:  "docs/phase-1/10-state-machines.md §30.7",
	States: []fsm.StateSpec[State]{
		{State: StateReceived, Kind: fsm.KindInitial, Doc: "Fetched or uploaded; raw material staged"},
		{State: StateVerifying, Kind: fsm.KindIntermediate, Doc: "Document checks in progress"},
		{State: StateVerified, Kind: fsm.KindIntermediate, Doc: "Every document gate passed"},
		{State: StateInconclusive, Kind: fsm.KindIntermediate, Doc: "Required document evidence UNKNOWN after the attempt caps"},
		{State: StateRejected, Kind: fsm.KindTerminal, Doc: "A document gate failed"},
		{State: StateDiscarded, Kind: fsm.KindTerminal, Doc: "Session ended while inconclusive"},
		{State: StateExpired, Kind: fsm.KindTerminal, Doc: "The document's own expiry was reached"},
		{State: StateSourceRevoked, Kind: fsm.KindTerminal, Doc: "The issuing source reports revocation"},
		{State: StateSuperseded, Kind: fsm.KindTerminal, Doc: "A newer verified document of the same type replaced it"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerReceive, To: StateReceived,
			Actors: []fsm.ActorKind{fsm.ActorService, fsm.ActorInstitution},
			Event:  "OvdReceived", Audit: "OVD_RECEIVED",
			Doc: "Claims are stored encrypted at receipt. They are not trusted until the record is VERIFIED; the state, not the presence of claims, is what says so.",
		},
		{
			Trigger: TriggerStartVerify, From: []State{StateReceived}, To: StateVerifying,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "OvdVerificationStarted", Audit: "OVD_VERIFICATION_STARTED",
		},
		{
			Trigger: TriggerVerified, From: []State{StateVerifying}, To: StateVerified,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "OvdVerified", Audit: "OVD_VERIFIED",
			Doc: "Signature, integrity and expiry evidence all PASS.",
		},
		{
			Trigger: TriggerRejected, From: []State{StateVerifying}, To: StateRejected,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "OvdRejected", Audit: "OVD_REJECTED",
		},
		{
			Trigger: TriggerInconclusive, From: []State{StateVerifying}, To: StateInconclusive,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "OvdInconclusive", Audit: "OVD_INCONCLUSIVE",
		},
		{
			Trigger: TriggerReverify, From: []State{StateInconclusive}, To: StateVerifying,
			Actors: []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorReviewer},
			Event:  "OvdVerificationStarted", Audit: "OVD_REVERIFY_REQUESTED",
		},
		{
			Trigger: TriggerDiscard, From: []State{StateInconclusive}, To: StateDiscarded,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "OvdDiscarded", Audit: "OVD_DISCARDED",
		},
		{
			Trigger: TriggerExpire, From: []State{StateVerified}, To: StateExpired,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "OvdExpired", Audit: "OVD_EXPIRED",
		},
		{
			Trigger: TriggerSourceRevoked, From: []State{StateVerified}, To: StateSourceRevoked,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "OvdSourceRevoked", Audit: "OVD_SOURCE_REVOKED",
		},
		{
			Trigger: TriggerSupersede, From: []State{StateVerified}, To: StateSuperseded,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "OvdSuperseded", Audit: "OVD_SUPERSEDED",
		},
	},
})

// MaterialState is the Raw Document Material lifecycle, persisted in
// raw_document_materials.state.
type MaterialState string

const (
	MaterialStaged       MaterialState = "STAGED_ENCRYPTED"
	MaterialRetained     MaterialState = "RETAINED"
	MaterialLegalHold    MaterialState = "LEGAL_HOLD"
	MaterialPurgePending MaterialState = "PURGE_PENDING"
	MaterialPurged       MaterialState = "PURGED"
)

// Raw Document Material triggers.
const (
	TriggerStage         fsm.Trigger = "stage"
	TriggerRetain        fsm.Trigger = "retain"
	TriggerSchedulePurge fsm.Trigger = "schedule_purge"
	TriggerPlaceHold     fsm.Trigger = "place_legal_hold"
	TriggerReleaseHold   fsm.Trigger = "release_legal_hold"
	TriggerPurge         fsm.Trigger = "purge"
)

// MaterialMachine implements docs/phase-1/10-state-machines.md §30.8.
var MaterialMachine = fsm.MustNew(fsm.Definition[MaterialState]{
	Name: "raw_document_material",
	Doc:  "docs/phase-1/10-state-machines.md §30.8",
	States: []fsm.StateSpec[MaterialState]{
		{State: MaterialStaged, Kind: fsm.KindInitial, Doc: "Encrypted bytes stored while the session runs"},
		{State: MaterialRetained, Kind: fsm.KindIntermediate, Doc: "Kept for record-keeping until retention_until"},
		{State: MaterialLegalHold, Kind: fsm.KindIntermediate, Doc: "Purge blocked by a legal hold"},
		{State: MaterialPurgePending, Kind: fsm.KindIntermediate, Doc: "Scheduled for crypto-shredding"},
		{State: MaterialPurged, Kind: fsm.KindTerminal, Doc: "Blob deleted and data key destroyed"},
	},
	Transitions: []fsm.Transition[MaterialState]{
		{
			Trigger: TriggerStage, To: MaterialStaged,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "RawMaterialStaged", Audit: "RAW_MATERIAL_STAGED",
			Doc: "Only after every chunk is written and the data key wrapped. A partial stream leaves no row.",
		},
		{
			Trigger: TriggerRetain, From: []MaterialState{MaterialStaged}, To: MaterialRetained,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "RawMaterialRetained", Audit: "RAW_MATERIAL_RETAINED",
		},
		{
			Trigger: TriggerSchedulePurge, From: []MaterialState{MaterialStaged, MaterialRetained}, To: MaterialPurgePending,
			Actors: []fsm.ActorKind{fsm.ActorService, fsm.ActorInstitution},
			Event:  "RawMaterialPurgeScheduled", Audit: "RAW_MATERIAL_PURGE_SCHEDULED",
			Doc: "From RETAINED only once retention has elapsed and no hold is in place; LEGAL_HOLD has no path here.",
		},
		{
			Trigger: TriggerPlaceHold, From: []MaterialState{MaterialRetained}, To: MaterialLegalHold,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "RawMaterialHoldPlaced", Audit: "LEGAL_HOLD_PLACED",
		},
		{
			Trigger: TriggerReleaseHold, From: []MaterialState{MaterialLegalHold}, To: MaterialRetained,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "RawMaterialHoldReleased", Audit: "LEGAL_HOLD_RELEASED",
		},
		{
			Trigger: TriggerPurge, From: []MaterialState{MaterialPurgePending}, To: MaterialPurged,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "RawMaterialPurged", Audit: "RAW_MATERIAL_PURGED",
			Doc: "Only once the blob deletion is confirmed. A failed delete leaves the material PURGE_PENDING to be retried.",
		},
	},
})

func init() {
	fsm.Register("ovd_records", "state", RecordMachine)
	fsm.Register("raw_document_materials", "state", MaterialMachine)
}
