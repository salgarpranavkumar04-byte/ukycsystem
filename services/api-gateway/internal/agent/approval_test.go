package agent_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
)

// P2.9 / OD-17: an institution's own permission for each signature.
//
// The agent verifies approvals and never mints them. These tests hold that
// line from both sides: an approval the institution did not sign is refused,
// and the agent refuses to sign the approval context at all.

func approvingAgent(t *testing.T, perMinute int, now func() time.Time) (*fixture, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	f := &fixture{logPath: filepath.Join(t.TempDir(), "signing-log.jsonl"),
		keys: map[signing.Purpose]*signing.LocalSigner{}}
	k := key(t, string(signing.PurposeCredentialSigning)+"/v1", signing.PurposeCredentialSigning)
	f.keys[signing.PurposeCredentialSigning] = k
	log, err := agent.OpenSigningLog(f.logPath)
	must(t, err)
	f.agent, err = agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: institution,
		Environment: "dev", PerMinute: perMinute, PerDay: 1000, ApprovalKey: pub, Now: now},
		[]agent.Key{k}, log)
	must(t, err)
	return f, priv
}

func anApproval() agent.Approval {
	return agent.Approval{
		InstitutionID: institution, Environment: "dev",
		Purpose: string(signing.PurposeCredentialSigning), RequestedBy: auth.RequestedBy,
		NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z",
		MaxSignatures: 5, ApprovalID: "ap-1",
	}
}

func signedApproval(t *testing.T, priv ed25519.PrivateKey, ap agent.Approval) agent.SignedApproval {
	t.Helper()
	obj, err := signing.Build(signing.CtxSigningApproval, signing.Header{Typ: "SigningApproval",
		IssuerInstitutionID: ap.InstitutionID, KeyID: "bank-a-approval/v1", Alg: signing.Ed25519}, ap)
	must(t, err)
	return agent.SignedApproval{
		Signed: base64.RawURLEncoding.EncodeToString(obj),
		Sig:    base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, obj)),
	}
}

func credentialRequest(t *testing.T, f *fixture, ap agent.SignedApproval) agent.SignRequest {
	t.Helper()
	k := f.keys[signing.PurposeCredentialSigning]
	req := request(t, signing.CtxCredential, signing.Header{Typ: portable.HeaderType,
		IssuerInstitutionID: institution, KeyID: k.KeyID(), Alg: signing.Ed25519}, credentialPayload())
	req.Approval = ap
	return req
}

// Without an approval the agent signs nothing, and records nothing.
func TestAnApprovingAgentRefusesAnUnapprovedRequest(t *testing.T) {
	f, _ := approvingAgent(t, 100, nil)
	if !f.agent.RequiresApproval() {
		t.Fatal("an agent given an approval key should require approvals")
	}
	refused(t, f, credentialRequest(t, f, agent.SignedApproval{}), "APPROVAL_MISSING")
	// The log file is created by its first append, so nothing written at all is
	// the strongest form of "nothing was recorded".
	if _, err := os.Stat(f.logPath); !os.IsNotExist(err) {
		records, err := agent.ReadSigningLog(f.logPath)
		must(t, err)
		if len(records) != 0 {
			t.Fatalf("a refused request reached the signing log: %+v", records)
		}
	}
}

// An approved request is signed, and the log says which approval it was taken
// under — so reconciliation can ask not only "did we issue this?" but "under
// which permission?".
func TestAnApprovedRequestIsSignedAndTheApprovalIsRecorded(t *testing.T) {
	f, priv := approvingAgent(t, 100, nil)
	req := credentialRequest(t, f, signedApproval(t, priv, anApproval()))
	resp, err := f.agent.Sign(req)
	must(t, err)

	signed, _ := base64.RawURLEncoding.DecodeString(req.SigningObject)
	sig, _ := base64.RawURLEncoding.DecodeString(resp.Signature)
	k := f.keys[signing.PurposeCredentialSigning]
	if _, err := signing.Verify(k.RegistryKey(), signing.CtxCredential, signed, sig); err != nil {
		t.Fatalf("the approved signature does not verify: %v", err)
	}
	records, err := agent.ReadSigningLog(f.logPath)
	must(t, err)
	if len(records) != 1 || records[0].ApprovalID != "ap-1" {
		t.Fatalf("the signing log does not record the approval: %+v", records)
	}
}

// The whole point: an approval the institution did not sign buys nothing. A
// platform that could forge one would be back where it started.
func TestAnApprovalFromTheWrongKeyIsRefused(t *testing.T) {
	f, _ := approvingAgent(t, 100, nil)
	_, attacker, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	refused(t, f, credentialRequest(t, f, signedApproval(t, attacker, anApproval())), "APPROVAL_SIGNATURE_INVALID")
}

// An approval is a scope, not a blanket. Each field that narrows it is checked.
func TestAnApprovalIsRefusedOutsideItsScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*agent.Approval)
	}{
		{"another institution", func(a *agent.Approval) { a.InstitutionID = "bank-b" }},
		{"another environment", func(a *agent.Approval) { a.Environment = "prod" }},
		{"another purpose", func(a *agent.Approval) { a.Purpose = string(signing.PurposeStatusSigning) }},
		{"another principal", func(a *agent.Approval) { a.RequestedBy = "svc_other" }},
		{"no signatures at all", func(a *agent.Approval) { a.MaxSignatures = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, priv := approvingAgent(t, 100, nil)
			ap := anApproval()
			tc.mutate(&ap)
			refused(t, f, credentialRequest(t, f, signedApproval(t, priv, ap)), "APPROVAL_SCOPE")
		})
	}
}

// A window that has not opened, or has closed, is not a window.
func TestAnApprovalIsRefusedOutsideItsWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		now  time.Time
	}{
		{"before it opens", time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)},
		{"after it closes", time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, priv := approvingAgent(t, 100, func() time.Time { return tc.now })
			refused(t, f, credentialRequest(t, f, signedApproval(t, priv, anApproval())), "APPROVAL_WINDOW")
		})
	}
}

// The budget is what bounds a compromised platform: it may forge only as many
// as the institution allowed.
func TestAnApprovalsBudgetIsFinite(t *testing.T) {
	f, priv := approvingAgent(t, 100, nil)
	ap := anApproval()
	ap.MaxSignatures = 2
	signed := signedApproval(t, priv, ap)
	for i := range 2 {
		if _, err := f.agent.Sign(credentialRequest(t, f, signed)); err != nil {
			t.Fatalf("signature %d of an allowance of 2 was refused: %v", i+1, err)
		}
	}
	refused(t, f, credentialRequest(t, f, signed), "APPROVAL_BUDGET_EXCEEDED")
}

// An unapproved caller must not be able to exhaust the rate limit, or refusing
// it would itself be the denial of service. The approval is checked first.
func TestAnUnapprovedRequestDoesNotBurnTheRateLimit(t *testing.T) {
	f, priv := approvingAgent(t, 1, nil)
	refused(t, f, credentialRequest(t, f, agent.SignedApproval{}), "APPROVAL_MISSING")
	if _, err := f.agent.Sign(credentialRequest(t, f, signedApproval(t, priv, anApproval()))); err != nil {
		t.Fatalf("the refused request consumed the minute's only signature: %v", err)
	}
}

// An allowance counts signatures the agent released, not attempts it
// abandoned. A request that fails after taking one gives it back.
func TestAFailedRequestGivesBackItsApproval(t *testing.T) {
	f, priv := approvingAgent(t, 100, nil)
	ap := anApproval()
	ap.MaxSignatures = 2
	signed := signedApproval(t, priv, ap)

	// One real signature, which also creates the log file.
	if _, err := f.agent.Sign(credentialRequest(t, f, signed)); err != nil {
		t.Fatalf("the first approved signature was refused: %v", err)
	}
	// The second fails after the budget is taken: the log cannot be written.
	must(t, os.Chmod(f.logPath, 0o400))
	_, err := f.agent.Sign(credentialRequest(t, f, signed))
	var refusal *agent.Refusal
	if !errors.As(err, &refusal) || refusal.Reason != "SIGNING_LOG_UNAVAILABLE" {
		must(t, os.Chmod(f.logPath, 0o600))
		t.Skipf("could not make the signing log unwritable (got %v); the refund path is untested here", err)
	}
	must(t, os.Chmod(f.logPath, 0o600))
	// Without a refund the allowance of 2 would now be spent.
	if _, err := f.agent.Sign(credentialRequest(t, f, signed)); err != nil {
		t.Fatalf("the abandoned attempt consumed an approved signature: %v", err)
	}
}

// The platform's own agent has no institution standing outside it to grant
// permission, so an approval key there would be theatre.
func TestOnlyAnInstitutionAgentTakesAnApprovalKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "log.jsonl"))
	must(t, err)
	k := key(t, "ops/v1", signing.PurposeRegistryOps)
	_, err = agent.New(agent.Config{Mode: agent.ModeTrust, RegistryID: registryID, Environment: "dev",
		PerMinute: 10, PerDay: 10, ApprovalKey: pub}, []agent.Key{k}, log)
	if err == nil {
		t.Fatal("a trust agent accepted an institution approval key")
	}
}

// The load-bearing asymmetry: the agent checks approvals and cannot make one.
// If it could, a platform that compromised the agent could approve its own
// requests, and the control would be worth nothing.
func TestTheAgentNeverSignsAnApproval(t *testing.T) {
	f, _ := approvingAgent(t, 100, nil)
	k := f.keys[signing.PurposeCredentialSigning]
	req := request(t, signing.CtxSigningApproval, signing.Header{Typ: "SigningApproval",
		IssuerInstitutionID: institution, KeyID: k.KeyID(), Alg: signing.Ed25519}, anApproval())
	refused(t, f, req, "CONTEXT_NOT_SIGNED_HERE")
}
