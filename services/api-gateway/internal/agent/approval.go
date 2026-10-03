package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// Institution-held signing approval (P2.9, OD-17, closing R-21 and TH-14).
//
// # The problem this solves
//
// Until now the agent's Authorization was metadata: a job id, a request id and
// a principal, all supplied by the caller. The caller is the platform. So a
// compromised platform could ask an institution's agent to sign anything that
// fitted a schema, and the only defence was reconciliation — comparing the
// agent's signing log against the registry *afterwards*. That is detection,
// not prevention, which is precisely what R-21 recorded.
//
// # Why the approval key is never held here
//
// An approval the agent could mint would be worth nothing: the platform asks
// the agent for signatures, so an agent holding the approval key could be
// asked for an approval too. The institution therefore keeps that key where
// the platform has no connection to it — offline, or on the institution's own
// machine — and the agent is given only the **public half**.
//
// The agent verifies; it never signs this context. `signing.Purpose`'s table
// enforces the other half of that: an `institution_approval` key may sign only
// `ukyc/signing-approval/v1`, and nothing else may sign it.
//
// # What an approval is, and is not
//
// It is a window and a budget: this principal may ask for signatures of this
// purpose, for this institution and environment, between these times, up to
// this many. It is not per-credential — a bank issuing thousands cannot
// approve each one by hand, and pretending otherwise would produce a control
// nobody operates and everybody bypasses.
//
// What it buys is a bound: a compromised platform can forge only inside a
// window the institution actually opened, only as many as it allowed, and
// every one of them lands in a signing log the institution reconciles. The
// blast radius becomes something an institution chose rather than something it
// discovers.

// Approval is what an institution signs to let the platform ask for
// signatures.
type Approval struct {
	// InstitutionID and Environment must match the agent's own.
	InstitutionID string `json:"institution_id"`
	Environment   string `json:"environment"`
	// Purpose is the key purpose this approval covers, so approving credential
	// issuance does not also approve status lists.
	Purpose string `json:"purpose"`
	// RequestedBy is the platform principal allowed to ask. An approval for
	// "any caller" would be an approval of the network, not of a party.
	RequestedBy string `json:"requested_by"`
	// NotBefore and NotAfter bound the window, RFC 3339.
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	// MaxSignatures bounds how many may be taken under it.
	MaxSignatures int `json:"max_signatures"`
	// ApprovalID makes two otherwise identical approvals distinguishable, and
	// is what the agent counts against.
	ApprovalID string `json:"approval_id"`
}

// SignedApproval is an approval and the institution's signature over it.
type SignedApproval struct {
	// Signed is the canonical signing object, exactly as it was signed.
	Signed string `json:"signed"`
	Sig    string `json:"sig"`
}

// Additional refusal reasons.
const (
	ReasonApprovalMissing  = "APPROVAL_MISSING"
	ReasonApprovalInvalid  = "APPROVAL_SIGNATURE_INVALID"
	ReasonApprovalScope    = "APPROVAL_SCOPE"
	ReasonApprovalWindow   = "APPROVAL_WINDOW"
	ReasonApprovalExceeded = "APPROVAL_BUDGET_EXCEEDED"
)

// approvals holds the approvals an agent will accept, and how much of each
// has been spent.
type approvals struct {
	mu sync.Mutex
	// key is the institution's approval public key. Verification only: this
	// type cannot sign.
	key   ed25519.PublicKey
	spent map[string]int
	now   func() time.Time
}

func newApprovals(key ed25519.PublicKey, now func() time.Time) *approvals {
	if now == nil {
		now = time.Now
	}
	return &approvals{key: key, spent: map[string]int{}, now: now}
}

// verify checks that an approval is genuine and covers this request. It takes
// nothing from the budget: a request refused after this point — by the rate
// limiter, or because the signing log is unavailable — must not consume an
// institution's allowance for a signature that was never released.
func (a *approvals) verify(signed SignedApproval, institutionID, environment, purpose,
	requestedBy string) (Approval, error) {
	if strings.TrimSpace(signed.Signed) == "" || strings.TrimSpace(signed.Sig) == "" {
		return Approval{}, refuse(ReasonApprovalMissing,
			"this agent requires an institution-signed approval for every signature")
	}
	object, err := base64.RawURLEncoding.DecodeString(signed.Signed)
	if err != nil || len(object) == 0 || len(object) > maxObjectBytes {
		return Approval{}, refuse(ReasonApprovalInvalid,
			"the approval object is not base64url of at most %d bytes", maxObjectBytes)
	}
	// The same rule the agent applies to what it signs: only canonical bytes,
	// never a rebuilt object.
	canonical, err := canonjson.Canonicalize(object)
	if err != nil || string(canonical) != string(object) {
		return Approval{}, refuse(ReasonApprovalInvalid, "the approval object is not in canonical form")
	}
	sig, err := base64.RawURLEncoding.DecodeString(signed.Sig)
	if err != nil {
		return Approval{}, refuse(ReasonApprovalInvalid, "the approval signature is not base64url")
	}
	if len(a.key) != ed25519.PublicKeySize {
		return Approval{}, refuse(ReasonApprovalMissing, "this agent has no institution approval key to check against")
	}
	if !ed25519.Verify(a.key, object, sig) {
		return Approval{}, refuse(ReasonApprovalInvalid, "the approval is not signed by this institution's approval key")
	}

	var obj signing.Object
	if err := json.Unmarshal(object, &obj); err != nil {
		return Approval{}, refuse(ReasonApprovalInvalid, "the approval object does not parse")
	}
	if obj.Ctx != signing.CtxSigningApproval {
		return Approval{}, refuse(ReasonApprovalInvalid, "the approval is signed under %q, not %s",
			obj.Ctx, signing.CtxSigningApproval)
	}
	var approval Approval
	if err := json.Unmarshal(obj.Payload, &approval); err != nil {
		return Approval{}, refuse(ReasonApprovalInvalid, "the approval payload does not parse")
	}

	switch {
	case approval.InstitutionID != institutionID:
		return Approval{}, refuse(ReasonApprovalScope, "the approval is for another institution")
	case approval.Environment != environment:
		return Approval{}, refuse(ReasonApprovalScope, "the approval is for environment %q", approval.Environment)
	case approval.Purpose != purpose:
		// Approving credential issuance must not also approve status lists.
		return Approval{}, refuse(ReasonApprovalScope, "the approval covers %s, not %s", approval.Purpose, purpose)
	case approval.RequestedBy != requestedBy:
		return Approval{}, refuse(ReasonApprovalScope, "the approval is for principal %q", approval.RequestedBy)
	case approval.MaxSignatures <= 0:
		return Approval{}, refuse(ReasonApprovalScope, "the approval permits no signatures")
	case strings.TrimSpace(approval.ApprovalID) == "":
		return Approval{}, refuse(ReasonApprovalInvalid, "the approval has no id, so its budget cannot be counted")
	}
	if _, _, err := approval.window(); err != nil {
		return Approval{}, err
	}
	return approval, nil
}

// spend takes one signature from an approval's budget. The window and the
// count are re-checked inside one critical section, so two concurrent requests
// cannot both take the last signature, and an approval cannot expire between
// the check and the spend.
func (a *approvals) spend(approval Approval) error {
	notBefore, notAfter, err := approval.window()
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now().UTC()
	if now.Before(notBefore) || !now.Before(notAfter) {
		return refuse(ReasonApprovalWindow, "the approval's window does not include now")
	}
	if a.spent[approval.ApprovalID] >= approval.MaxSignatures {
		return refuse(ReasonApprovalExceeded, "this approval's %d signatures are spent", approval.MaxSignatures)
	}
	a.spent[approval.ApprovalID]++
	return nil
}

// refund returns a signature to its budget, for a request that spent one and
// then failed before the signature was released. An institution's allowance
// counts signatures it issued, not attempts the agent abandoned.
func (a *approvals) refund(approvalID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.spent[approvalID] > 0 {
		a.spent[approvalID]--
	}
}

// window parses an approval's bounds, rejecting one that is unreadable or
// ends before it begins.
func (ap Approval) window() (time.Time, time.Time, error) {
	notBefore, err1 := time.Parse(time.RFC3339, ap.NotBefore)
	notAfter, err2 := time.Parse(time.RFC3339, ap.NotAfter)
	if err1 != nil || err2 != nil {
		return time.Time{}, time.Time{}, refuse(ReasonApprovalInvalid, "the approval's window is not RFC 3339")
	}
	if !notAfter.After(notBefore) {
		return time.Time{}, time.Time{}, refuse(ReasonApprovalInvalid, "the approval's window ends before it begins")
	}
	return notBefore, notAfter, nil
}

// Spent reports how much of an approval has been used, for an operator.
func (a *approvals) Spent(approvalID string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.spent[approvalID]
}

// ParseApprovalKey reads an institution's approval public key.
func ParseApprovalKey(base64url string) (ed25519.PublicKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(base64url))
	if err != nil {
		return nil, fmt.Errorf("agent: the approval key is not base64url: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("agent: the approval key is not an Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}
