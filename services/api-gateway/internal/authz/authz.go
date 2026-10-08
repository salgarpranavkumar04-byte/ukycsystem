// Package authz decides whether a principal may perform an action.
//
// Deny by default: an action with no rule is denied, and adding an endpoint
// without adding its rule fails closed rather than open
// (docs/phase-1/08-consent-authorization-revocation.md §24.2).
//
// The rules are a static Go table for the same reason the state machines are
// (ADR-025): who may do what is security logic, and runtime-editable rules
// would make it changeable without a code review.
//
// This package answers one question only — may a principal of this shape
// attempt this action. Three other layers sit beside it and none is a
// substitute for another:
//
//   - Tenant scoping. Every repository query is scoped to the principal's
//     tenant, so a resource of another tenant reads as absent. That is what
//     makes a cross-tenant id a 404 rather than a 403: a 403 would confirm the
//     resource exists (§24.2).
//   - Capabilities. can_issue and can_rely come from the institution row, not
//     from the key. An ACTIVE institution is not automatically a trusted issuer.
//   - Domain guards. An authorised action can still be an illegal transition;
//     the FSM decides that, and does so after this.
package authz

import (
	"fmt"
	"sort"

	"ukyc/services/api-gateway/internal/auth"
)

// Action names something a principal can attempt. Actions are coarse — one per
// operation, not one per endpoint — so the table stays readable.
type Action string

// The action set. Phase 1B's issuance actions are here; its transfer and
// reliance actions are deliberately absent rather than declared and denied,
// so that an attempt to use one now fails as an unknown action.
const (
	ActionSessionCreate      Action = "session.create"
	ActionSessionRead        Action = "session.read"
	ActionSessionCancel      Action = "session.cancel"
	ActionCheckSubmit        Action = "check.submit"
	ActionReviewResolve      Action = "review.resolve"
	ActionOVDRead            Action = "ovd.read"
	ActionBlockRead          Action = "block.read"
	ActionBlockSuspend       Action = "block.suspend"
	ActionBlockClose         Action = "block.close"
	ActionBlockRevoke        Action = "block.revoke"
	ActionBlockClaimsRead    Action = "block.claims.read"
	ActionChangeRecord       Action = "kyc_change.record"
	ActionChangeRead         Action = "kyc_change.read"
	ActionChangeNoticeRead   Action = "change_notification.read"
	ActionChangeNoticeAck    Action = "change_notification.acknowledge"
	ActionChangeRetrieve     Action = "change_notification.retrieve"
	ActionNoticeRead         Action = "notice.read"
	ActionNoticeAck          Action = "notice.acknowledge"
	ActionEvidenceInvalidate Action = "evidence.invalidate"
	ActionReviewTaskRead     Action = "review_task.read"
	ActionReviewTaskResolve  Action = "review_task.resolve"
	ActionReuseRequest       Action = "reuse_request.create"
	ActionLinkRead           Action = "reliance_link.read"
	ActionLinkLifecycle      Action = "reliance_link.lifecycle"
	// Webhook endpoints are an institution's own configuration (P2.3).
	ActionWebhookRead      Action = "webhook_endpoint.read"
	ActionWebhookConfigure Action = "webhook_endpoint.configure"
	ActionAuditExport      Action = "audit.export"
	ActionCheckpointRead   Action = "checkpoint.read"
	ActionCheckpointAck    Action = "checkpoint.acknowledge"
	ActionInstitutionRead  Action = "institution.read"
	// Governance actions run against the platform tenant.
	ActionInstitutionRegister  Action = "institution.register"
	ActionInstitutionApprove   Action = "institution.approve"
	ActionInstitutionReject    Action = "institution.reject"
	ActionInstitutionReinstate Action = "institution.reinstate"
	ActionInstitutionSuspend   Action = "institution.suspend"
	ActionInstitutionRevoke    Action = "institution.revoke"
	// Key registration and revocation run on the caller's own institution;
	// activation, rejection and a compromise declaration are governance's.
	ActionKeyRegister   Action = "key.register"
	ActionKeyRevoke     Action = "key.revoke"
	ActionKeyActivate   Action = "key.activate"
	ActionKeyReject     Action = "key.reject"
	ActionKeyCompromise Action = "key.compromise"

	// Credentials (Phase 1B, §34.2 C).
	ActionCredentialIssue  Action = "credential.issue"
	ActionCredentialRead   Action = "credential.read"
	ActionCredentialStatus Action = "credential.status"
	ActionShareCodeIssue   Action = "sharecode.issue"

	// The credential transfer, for the relier (Sprint 1.6). The holder's
	// routes are authenticated by the holder session, not by this table.
	ActionTransferCreate Action = "transfer.create"
	ActionTransferRead   Action = "transfer.read"
	ActionTransferCancel Action = "transfer.cancel"
	// ActionDeliveryRetrieve is the relier taking what it was authorized to
	// receive. It needs can_rely as well as the role: an institution that may
	// no longer rely may no longer collect.
	ActionDeliveryRetrieve Action = "delivery.retrieve"
	// ActionConsentRead is an institution reading a consent it is party to:
	// its own session's, or the transfer consent given to it. Which consents
	// those are is the read's to decide, not the role's.
	ActionConsentRead Action = "consent.read"
)

// Capability is a requirement drawn from the institution row rather than the key.
type Capability uint8

const (
	// CapNone means no institution capability is required.
	CapNone Capability = iota
	// CapIssue requires institutions.can_issue.
	CapIssue
	// CapRely requires institutions.can_rely.
	CapRely
)

// rule is what an action requires.
type rule struct {
	// AnyRole permits the action to a principal holding any one of these. An
	// empty list means no role satisfies it, which is how an action is declared
	// but reachable only to another principal kind.
	anyRole []auth.Role
	// capability is checked against the principal's institution.
	capability Capability
	// doc records where the rule comes from.
	doc string
}

// rules is the authorization matrix of §24.3, as far as it is built.
//
// Every entry names the role that may attempt the action. Ownership is not
// expressed here: it is enforced by tenant-scoped queries, which is why the
// matrix's "O" column has no counterpart in this table.
var rules = map[Action]rule{
	ActionSessionCreate: {anyRole: []auth.Role{auth.RoleOnboarding}, doc: "§24.3 create own verification session"},
	ActionSessionRead:   {anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer}, doc: "§24.3 read own verification session"},
	ActionSessionCancel: {anyRole: []auth.Role{auth.RoleOnboarding}, doc: "§34.2 A cancel own verification session"},
	ActionCheckSubmit:   {anyRole: []auth.Role{auth.RoleOnboarding}, doc: "§24.3 submit checks"},
	ActionReviewResolve: {anyRole: []auth.Role{auth.RoleReviewer}, doc: "§24.3 resolve manual review"},
	ActionOVDRead:       {anyRole: []auth.Role{auth.RoleReviewer}, doc: "§24.3 read own OVD record (CDD_REVIEW)"},

	ActionBlockRead:       {anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer}, doc: "§24.3 read own Identity Block"},
	ActionBlockSuspend:    {anyRole: []auth.Role{auth.RoleIssuerAdmin}, doc: "§24.3 suspend own Identity Block"},
	ActionBlockClose:      {anyRole: []auth.Role{auth.RoleIssuerAdmin}, doc: "§24.3 close own Identity Block"},
	ActionBlockRevoke:     {anyRole: []auth.Role{auth.RoleIssuerAdmin}, doc: "§34.2 B revoke own Identity Block"},
	ActionBlockClaimsRead: {anyRole: []auth.Role{auth.RoleReviewer}, doc: "§34.2 B read own block claims (CDD_REVIEW)"},
	// A change re-verifies a customer and re-issues what was signed, so it is
	// the onboarding principal's to record — the same one that onboarded them.
	ActionChangeRecord: {anyRole: []auth.Role{auth.RoleOnboarding}, doc: "18 §J record a KYC change on own block"},
	ActionChangeRead:   {anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleIssuerAdmin}, doc: "18 §J read own KYC change"},
	// The inbox of what this institution's upstream issuers changed, and its
	// own answer. Acknowledging is a statement about its own customer, so it
	// is the relying principal's to make — not an auditor's, not an issuer's.
	ActionChangeNoticeRead: {anyRole: []auth.Role{auth.RoleRelier, auth.RoleOnboarding, auth.RoleReviewer}, doc: "18 §J read own change notifications"},
	ActionChangeNoticeAck:  {anyRole: []auth.Role{auth.RoleRelier, auth.RoleOnboarding}, doc: "18 §J acknowledge own change notification"},
	// Collecting the successor is receiving the customer's data again, so it
	// is the same capability as onboarding on a delivery in the first place.
	ActionChangeRetrieve: {anyRole: []auth.Role{auth.RoleRelier, auth.RoleOnboarding}, doc: "18 §G.3 retrieve a successor under the holder's standing permission"},

	ActionNoticeRead: {anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleIssuerAdmin, auth.RoleRelier}, doc: "§24.3 read own notices"},
	ActionNoticeAck:  {anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleIssuerAdmin, auth.RoleRelier}, doc: "§8.4 acknowledge own notice"},
	// Withdrawing a finding is a reviewer's judgement about its own institution's evidence.
	ActionEvidenceInvalidate: {anyRole: []auth.Role{auth.RoleReviewer}, doc: "R-24 withdraw own finding"},
	ActionReviewTaskRead:     {anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleRelier}, doc: "R-24 read own review tasks"},
	ActionReviewTaskResolve:  {anyRole: []auth.Role{auth.RoleReviewer, auth.RoleRelier}, doc: "R-24 answer own review task"},
	ActionReuseRequest:       {anyRole: []auth.Role{auth.RoleRelier, auth.RoleOnboarding}, doc: "ADR-030 reuse another institution's verification"},
	// A relier's own graph: its links for its own blocks, and their lifecycle.
	ActionLinkRead:      {anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleRelier}, doc: "§8.6 G1/G2 read own reliance links"},
	ActionLinkLifecycle: {anyRole: []auth.Role{auth.RoleRelier, auth.RoleIssuerAdmin}, doc: "§30.11 suspend, reinstate or revoke own link"},
	// An institution's own webhook endpoints. Configuring one is an admin act:
	// it names a URL the platform will post to, which is not a thing an
	// onboarding operator should be able to add.
	ActionWebhookRead:      {anyRole: []auth.Role{auth.RoleIssuerAdmin, auth.RoleRelier}, doc: "P2.3 read own webhook endpoints"},
	ActionWebhookConfigure: {anyRole: []auth.Role{auth.RoleIssuerAdmin}, doc: "P2.3 register or disable own webhook endpoint"},
	ActionAuditExport:      {anyRole: []auth.Role{auth.RoleAuditReader}, doc: "§24.3 export own audit"},
	ActionCheckpointRead:   {anyRole: []auth.Role{auth.RoleAuditReader}, doc: "§24.3 read own audit checkpoints"},
	ActionCheckpointAck:    {anyRole: []auth.Role{auth.RoleAuditReader}, doc: "§30.20 acknowledge own audit checkpoint"},

	// Reading the registry is open to every authenticated tenant: a verifier
	// that cannot read the trust registry cannot verify anything.
	ActionInstitutionRead: {
		anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleIssuerAdmin, auth.RoleRelier, auth.RoleAuditReader, auth.RoleGovernance},
		doc:     "§24.3 read trust registry snapshot",
	},

	ActionInstitutionRegister:  {anyRole: []auth.Role{auth.RoleGovernance}, doc: "§24.3 register institution"},
	ActionInstitutionApprove:   {anyRole: []auth.Role{auth.RoleGovernance}, doc: "§24.3 approve institution"},
	ActionInstitutionReject:    {anyRole: []auth.Role{auth.RoleGovernance}, doc: "§30.1 reject a registration"},
	ActionInstitutionReinstate: {anyRole: []auth.Role{auth.RoleGovernance}, doc: "§30.1 reinstate a suspended institution"},
	ActionInstitutionSuspend:   {anyRole: []auth.Role{auth.RoleGovernance, auth.RoleIssuerAdmin}, doc: "§24.3 suspend: governance, or the institution itself"},
	ActionInstitutionRevoke:    {anyRole: []auth.Role{auth.RoleGovernance}, doc: "§24.3 revoke institution"},

	ActionKeyRegister:   {anyRole: []auth.Role{auth.RoleIssuerAdmin}, doc: "§21.4 register own signing key (nonce, PoP, admin co-signature)"},
	ActionKeyRevoke:     {anyRole: []auth.Role{auth.RoleIssuerAdmin}, doc: "§30.2 revoke own signing key (admin co-signature)"},
	ActionKeyActivate:   {anyRole: []auth.Role{auth.RoleGovernance}, doc: "§21.4 step 7 activate a registered key"},
	ActionKeyReject:     {anyRole: []auth.Role{auth.RoleGovernance}, doc: "§30.2 reject a registered key"},
	ActionKeyCompromise: {anyRole: []auth.Role{auth.RoleGovernance}, doc: "§21.6 emergency compromise declaration"},

	ActionCredentialIssue:  {anyRole: []auth.Role{auth.RoleIssuerAdmin}, capability: CapIssue, doc: "§24.3 request issuance of own credential"},
	ActionCredentialRead:   {anyRole: []auth.Role{auth.RoleIssuerAdmin}, capability: CapIssue, doc: "§24.3 read own credentials"},
	ActionCredentialStatus: {anyRole: []auth.Role{auth.RoleIssuerAdmin}, capability: CapIssue, doc: "§24.3 suspend / reinstate / revoke own credential"},
	ActionShareCodeIssue:   {anyRole: []auth.Role{auth.RoleIssuerAdmin}, capability: CapIssue, doc: "§24.3 issue a holder share code for own credential"},

	ActionTransferCreate:   {anyRole: []auth.Role{auth.RoleRelier}, capability: CapRely, doc: "§24.3 create a transfer request"},
	ActionTransferRead:     {anyRole: []auth.Role{auth.RoleRelier}, doc: "§24.3 read the projection of own transfer"},
	ActionTransferCancel:   {anyRole: []auth.Role{auth.RoleRelier}, doc: "§24.3 cancel own transfer before authorization"},
	ActionDeliveryRetrieve: {anyRole: []auth.Role{auth.RoleRelier}, capability: CapRely, doc: "§24.3 retrieve own authorized delivery"},
	ActionConsentRead: {anyRole: []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleAuditReader, auth.RoleRelier},
		doc: "§34.2 F read a consent this institution is party to"},
}

// Reason is why a decision went the way it did. It names a rule, never data,
// so it is safe to return to the caller.
type Reason string

const (
	ReasonAllowed          Reason = "ALLOWED"
	ReasonUnknownAction    Reason = "UNKNOWN_ACTION"
	ReasonRoleMissing      Reason = "ROLE_NOT_HELD"
	ReasonCapabilityDenied Reason = "CAPABILITY_NOT_GRANTED"
	ReasonNoInstitution    Reason = "PRINCIPAL_HAS_NO_INSTITUTION"
)

// Decision is the outcome of a check.
type Decision struct {
	Allowed bool
	Reason  Reason
	Action  Action
}

// Error renders a denial for logging and for the audit record's reason code.
func (d Decision) Error() string {
	return fmt.Sprintf("authz: %s denied: %s", d.Action, d.Reason)
}

// Decide reports whether a principal may attempt an action.
//
// It takes no resource: ownership is a query concern, not a rule-table one.
// A handler calls Decide, then reads the resource scoped to the principal's
// tenant, and a resource that is not the principal's simply is not found.
func Decide(p auth.Principal, action Action) Decision {
	r, known := rules[action]
	if !known {
		// An action with no rule is denied. Adding a handler without adding its
		// rule therefore fails closed.
		return Decision{Reason: ReasonUnknownAction, Action: action}
	}

	if !holdsAny(p, r.anyRole) {
		return Decision{Reason: ReasonRoleMissing, Action: action}
	}

	switch r.capability {
	case CapIssue:
		if p.InstitutionID == nil {
			return Decision{Reason: ReasonNoInstitution, Action: action}
		}
		if !p.CanIssue {
			return Decision{Reason: ReasonCapabilityDenied, Action: action}
		}
	case CapRely:
		if p.InstitutionID == nil {
			return Decision{Reason: ReasonNoInstitution, Action: action}
		}
		if !p.CanRely {
			return Decision{Reason: ReasonCapabilityDenied, Action: action}
		}
	case CapNone:
	}

	return Decision{Allowed: true, Reason: ReasonAllowed, Action: action}
}

func holdsAny(p auth.Principal, roles []auth.Role) bool {
	for _, r := range roles {
		if p.HasRole(r) {
			return true
		}
	}
	return false
}

// Actions lists every action with a rule, sorted. The exhaustive test walks it.
func Actions() []Action {
	out := make([]Action, 0, len(rules))
	for a := range rules {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// RolesFor returns the roles that may attempt an action, sorted. Used by the
// exhaustive test and by documentation generation.
func RolesFor(action Action) []auth.Role {
	r, known := rules[action]
	if !known {
		return nil
	}
	out := append([]auth.Role(nil), r.anyRole...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Doc returns where an action's rule comes from in the design.
func Doc(action Action) string { return rules[action].doc }
