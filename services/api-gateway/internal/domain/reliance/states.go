// Package reliance is the Reliance Link: a directional, consented,
// holder-verified connection from one institution's identity block to another
// institution's credential lineage for the same person
// (docs/phase-1/02-identity-blocks-and-reliance-graph.md §8–9,
// docs/phase-1/10-state-machines.md §30.11).
//
// It is the relier's own record. It permits the relier to treat its block as
// held by the same person as the credential's subject, for its own CDD records
// and for receiving the issuer's status notices — until its validity ends. It
// does not make the two blocks one record, it carries no score and no
// transitive equivalence, and it lets neither institution discover a third.
//
// The issuer never sees a link. The only thing that connects the two sides is
// an opaque lineage reference that only the platform's router can resolve, and
// the router's mapping lives in the platform's own tenant.
package reliance

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is a link's lifecycle.
type State string

const (
	StateActive        State = "ACTIVE"
	StateSuspended     State = "SUSPENDED"
	StateExpired       State = "EXPIRED"
	StateRetentionOnly State = "RETENTION_ONLY"
	StateRevoked       State = "REVOKED"
	StateClosed        State = "CLOSED"
)

// Triggers.
const (
	TriggerCreate        fsm.Trigger = "create_link"
	TriggerAppendBasis   fsm.Trigger = "append_basis"
	TriggerRenew         fsm.Trigger = "renew_link"
	TriggerSuspend       fsm.Trigger = "suspend_link"
	TriggerReinstate     fsm.Trigger = "reinstate_link"
	TriggerRevoke        fsm.Trigger = "revoke_link"
	TriggerExpire        fsm.Trigger = "expire_link"
	TriggerRetentionOnly fsm.Trigger = "retain_link"
	TriggerClose         fsm.Trigger = "close_link"
)

// Reason codes a link's events carry.
const (
	ReasonChallenged        = "CHALLENGED"
	ReasonInvestigation     = "INVESTIGATION"
	ReasonUpstreamRevoked   = "UPSTREAM_REVOKED"
	ReasonUpstreamSuspended = "UPSTREAM_SUSPENDED"
	ReasonKeyCompromise     = "ISSUER_KEY_COMPROMISE"
	ReasonRelierDecision    = "RELIER_DECISION"
	ReasonConsentWithdrawn  = "CONSENT_WITHDRAWN"
	ReasonBlockClosed       = "RELIER_BLOCK_CLOSED"
	ReasonValidityElapsed   = "RELIANCE_VALIDITY_ELAPSED"
	ReasonRetentionElapsed  = "RETENTION_ELAPSED"
	// ReasonUpstreamCleared reinstates a link the router suspended, because the
	// issuer reinstated what it rests on. A link suspended for any other reason
	// is not cleared by that.
	ReasonUpstreamCleared = "UPSTREAM_REINSTATED"
	// ReasonUpstreamRevokedRefused is a reinstatement refused because the
	// credential the link rests on is revoked: nothing at the relier's end can
	// make it rely on that again.
	ReasonUpstreamRevokedRefused = "UPSTREAM_CREDENTIAL_REVOKED"
)

var (
	service = []fsm.ActorKind{fsm.ActorService}
	// Suspension has the widest set: the relier investigating, the holder
	// saying it was not them, governance, and the router carrying an upstream
	// change (§30.11).
	suspenders = []fsm.ActorKind{fsm.ActorRelier, fsm.ActorHolder, fsm.ActorGovernance, fsm.ActorService}
	// Clearing is the relier's or governance's — and the router's, for the one
	// case §8.4 gives it: a suspension the router itself made because the issuer
	// suspended what the link rests on, which the issuer has now reinstated.
	// The router clears nothing it did not cause; that guard is in the router,
	// because the machine cannot see who suspended what.
	clearers = []fsm.ActorKind{fsm.ActorRelier, fsm.ActorGovernance, fsm.ActorService}
	revokers = []fsm.ActorKind{fsm.ActorRelier, fsm.ActorGovernance}
)

// Machine implements §30.11. The Phase 5 states PROPOSED,
// MATCH_EVIDENCE_PENDING and REJECTED are deliberately absent: a
// match-derived link needs its own ADR, and a state in the machine that
// nothing can reach is an invitation to reach it.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "reliance_link",
	Doc:  "docs/phase-1/10-state-machines.md §30.11",
	States: []fsm.StateSpec[State]{
		{State: StateActive, Kind: fsm.KindInitial, Reenterable: true,
			Doc: "The relier may rely, and receives the issuer's notices; re-entered when a basis is appended"},
		{State: StateSuspended, Kind: fsm.KindIntermediate, Doc: "Under challenge, investigation, or an upstream change"},
		{State: StateExpired, Kind: fsm.KindIntermediate, Doc: "Past its reliance validity; no notices"},
		{State: StateRetentionOnly, Kind: fsm.KindIntermediate,
			Doc: "Consent withdrawn or the relier's block closed: the record is kept, and nothing is relied on"},
		{State: StateRevoked, Kind: fsm.KindIntermediate, Doc: "Confirmed false, or the relier's own decision"},
		{State: StateClosed, Kind: fsm.KindTerminal, Doc: "Retention ended"},
	},
	Transitions: []fsm.Transition[State]{
		{Trigger: TriggerCreate, To: StateActive, Actors: service,
			Event: "RelianceLinkCreated", Audit: "RELIANCE_LINK_CREATED",
			Doc: "A reuse session reached VERIFIED on a DELIVERED transfer of its own institution."},
		{Trigger: TriggerAppendBasis, From: []State{StateActive}, To: StateActive, Actors: service,
			Event: "RelianceLinkBasisAppended", Audit: "RELIANCE_LINK_BASIS_APPENDED",
			Doc: "A later presentation of the same lineage: one link, another basis, a longer validity."},
		{Trigger: TriggerRenew, From: []State{StateExpired}, To: StateActive, Actors: service,
			Event: "RelianceLinkRenewed", Audit: "RELIANCE_LINK_RENEWED"},
		{Trigger: TriggerSuspend, From: []State{StateActive}, To: StateSuspended, Actors: suspenders,
			Event: "RelianceLinkSuspended", Audit: "RELIANCE_LINK_SUSPENDED"},
		{Trigger: TriggerReinstate, From: []State{StateSuspended}, To: StateActive, Actors: clearers,
			Event: "RelianceLinkReinstated", Audit: "RELIANCE_LINK_REINSTATED",
			Doc: "Refused while the credential it rests on is revoked."},
		{Trigger: TriggerRevoke, From: []State{StateActive, StateSuspended}, To: StateRevoked, Actors: revokers,
			Event: "RelianceLinkRevoked", Audit: "RELIANCE_LINK_REVOKED"},
		{Trigger: TriggerExpire, From: []State{StateActive}, To: StateExpired, Actors: service,
			Event: "RelianceLinkExpired", Audit: "RELIANCE_LINK_EXPIRED"},
		{Trigger: TriggerRetentionOnly, From: []State{StateActive, StateSuspended, StateExpired}, To: StateRetentionOnly,
			Actors: service, Event: "RelianceLinkRetentionOnly", Audit: "RELIANCE_LINK_RETENTION_ONLY"},
		{Trigger: TriggerClose, From: []State{StateRetentionOnly, StateRevoked}, To: StateClosed, Actors: service,
			Event: "RelianceLinkClosed", Audit: "RELIANCE_LINK_CLOSED"},
	},
})

// Link types (§9.3).
const (
	// TypeCredentialReliance is a new relier block onboarded by reuse.
	TypeCredentialReliance = "CREDENTIAL_RELIANCE"
	// TypeExistingCustomer connects a block the relier already had.
	TypeExistingCustomer = "EXISTING_CUSTOMER_LINK"
)

func init() {
	fsm.Register("reliance_links", "state", Machine)
}
