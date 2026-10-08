//go:build dev

package e2e_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/domain/institutionreuse"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/testenv"
	"ukyc/services/api-gateway/internal/verifier"
)

// Phase 2B (ADR-030): reuse without a holder app. Apex Bank verified a person
// and holds their credential. Nova Finance, with the same person in its own
// app, pulls their government-signed document and asks uKYC to reuse the
// verification. Nova accepts only after checking, itself, the government's
// signature and Apex's — and uKYC never sees the package Apex releases.
func TestARelierReusesAVerificationCheckingBothSignaturesItself(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t, testenv.WithInstitutionCustody())
	s.Institutions.TrustAuthorizations(institution.AuthorizationKey{KeyID: s.PresentationBinding.KeyID(),
		Public: s.PresentationBinding.PublicKey()})

	// The government's key is in the registry before anyone relies on it.
	govKeyID, govKey := s.Source.IssuerKey()
	_, err := s.Governance.SetDocumentIssuerKey(ctx, trust.DocumentIssuerKeyRequest{
		DocumentIssuerID: s.Source.IssuerID(), KeyID: govKeyID, PublicKey: govKey, Environment: "dev",
		State: trust.DocumentIssuerKeyActive, ReasonCode: "ONBOARDED", Principal: "prin_gov", CommandID: uuid.NewString()})
	must(t, err)

	// Apex Bank: initial KYC and a credential, held by Apex.
	agents := s.Issuing(t)
	apex := s.IssuingTenant(t, false)
	agents.Add(t, apex.InstitutionID, "dev", apex.CredentialKey, apex.StatusKey)
	person := "reuse-" + uuid.NewString()[:8]
	s.Issued(t, apex, person)

	// The stand-in government document carries one disclosable claim, the
	// source's subject (R-23), so that is what Nova asks for.
	// Nova Finance: the same person, the same government document, pulled
	// with their consent in Nova's own app.
	nova := s.Tenant(t)
	doc, err := s.Source.Fetch(ctx, "nova-consent", person, "DRIVING_LICENCE")
	must(t, err)
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	oneTime, err := hpke.MarshalPublicKey(pub)
	must(t, err)
	consent := []byte(`{"purpose":"ACCOUNT_OPENING","recipient":"nova","claims":["subject_token"],"text":"v1"}`)

	verifierAtIntake, err := ovd.NewSourceDocumentVerifier(ovd.NewPGTrustList(s.Pool), "dev")
	must(t, err)
	svc, err := institutionreuse.New(s.Pool, s.Digests, verifierAtIntake, s.Institutions, s.PresentationBinding)
	must(t, err)
	res, err := svc.Reuse(ctx, institutionreuse.Request{TenantID: nova.ID, InstitutionID: nova.InstitutionID,
		Purpose: "ACCOUNT_OPENING", Claims: []string{"subject_token"}, Document: doc,
		RecipientKey: oneTime, ConsentArtefact: consent})
	must(t, err)
	if res.Outcome != institutionreuse.OutcomeReleased {
		t.Fatalf("reuse %s (%s), want RELEASED", res.Outcome, res.Reason)
	}

	// Nova checks everything itself, against the registry.
	_, _, err = s.Registry.IssueCheckpoint(ctx)
	must(t, err)
	v, err := verifier.New(verifier.Config{Environment: "dev"})
	must(t, err)
	in := verifier.ReuseInput{AudienceInstitutionID: nova.InstitutionID.String(),
		Document:        verifier.SourceDocument{SignedBytes: doc.SignedBytes, Signature: doc.Signature, KeyID: doc.KeyID},
		ConsentArtefact: consent, OneTimeKey: priv, Package: res.Package, Binding: res.Binding,
		ReceiptSigned: res.Receipt.SignedBytes, ReceiptSig: res.Receipt.Bytes}
	got := v.VerifyReuse(in, s.Snapshot(t))
	if !got.Accepted {
		t.Fatalf("Nova refused a genuine reuse: %v", got.ReasonCodes)
	}
	if got.IssuerInstitution != apex.InstitutionID.String() || got.Claims["subject_token"] != person || len(got.Claims) != 1 {
		t.Fatalf("released %v from %s", got.Claims, got.IssuerInstitution)
	}

	// Each link, broken, is refused.
	forged := in
	forged.Document.SignedBytes = append([]byte{}, doc.SignedBytes...)
	forged.Document.SignedBytes[len(forged.Document.SignedBytes)-2] ^= 1
	if r := v.VerifyReuse(forged, s.Snapshot(t)); r.Accepted {
		t.Error("a document the government did not sign was accepted")
	}
	otherConsent := in
	otherConsent.ConsentArtefact = []byte(`{"purpose":"SOMETHING_ELSE"}`)
	if r := v.VerifyReuse(otherConsent, s.Snapshot(t)); r.Accepted {
		t.Error("a reuse was accepted against a consent uKYC did not act on")
	}
	_, stranger, _ := hpke.GenerateKey()
	thief := in
	thief.OneTimeKey = stranger
	if r := v.VerifyReuse(thief, s.Snapshot(t)); r.Accepted {
		t.Error("someone without Nova's one-time key opened the package")
	}

	// A person nobody verified is not found, and nothing is released.
	unknown, err := s.Source.Fetch(ctx, "nova-consent", "nobody-"+uuid.NewString()[:8], "DRIVING_LICENCE")
	must(t, err)
	miss, err := svc.Reuse(ctx, institutionreuse.Request{TenantID: nova.ID, InstitutionID: nova.InstitutionID,
		Purpose: "ACCOUNT_OPENING", Claims: []string{"subject_token"}, Document: unknown, RecipientKey: oneTime,
		ConsentArtefact: consent})
	must(t, err)
	if miss.Outcome != institutionreuse.OutcomeNoEligible {
		t.Fatalf("an unknown person: %s, want NO_ELIGIBLE_VERIFICATION", miss.Outcome)
	}
}
