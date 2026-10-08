//go:build dev

package e2e_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/institutionreuse"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/providers/standin"
	"ukyc/services/api-gateway/internal/testenv"
	"ukyc/services/api-gateway/internal/verifier"
)

// Phase 2B (ADR-030): reuse as specified. Apex Bank verified a person and
// holds the exact government-signed document, its signed attestation of that
// verification, and the credential. Nova Finance, with the same person in its
// own app, proves their control of the identity now and their presence now,
// and receives Apex's exact document, attestation, credential and the
// authorized claim — sealed to Nova, unreadable by uKYC. Nova accepts only
// after checking the whole chain itself.
func TestReuseAsSpecified(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t, testenv.WithInstitutionCustody())
	s.InstitutionMock.TrustAuthorizations(institution.AuthorizationKey{KeyID: s.PresentationBinding.KeyID(),
		Public: s.PresentationBinding.PublicKey()})
	govKeyID, govKey := s.Source.IssuerKey()
	_, err := s.Governance.SetDocumentIssuerKey(ctx, trust.DocumentIssuerKeyRequest{
		DocumentIssuerID: s.Source.IssuerID(), KeyID: govKeyID, PublicKey: govKey, Environment: "dev",
		State: trust.DocumentIssuerKeyActive, ReasonCode: "ONBOARDED", Principal: "prin_gov", CommandID: uuid.NewString()})
	must(t, err)

	// Apex: initial KYC, attestation and credential, all held by Apex.
	agents := s.Issuing(t)
	apex := s.IssuingTenant(t, false)
	agents.Add(t, apex.InstitutionID, "dev", apex.CredentialKey, apex.StatusKey)
	person := "reuse-" + uuid.NewString()[:8]
	credID, _ := s.Issued(t, apex, person)
	must(t, s.Publish(t, apex.ID))

	// Nova: control of the identity now, a fresh short video, a nonce, a
	// one-time key, consent.
	nova := s.Tenant(t)
	control, err := s.Source.Fetch(ctx, "nova-consent", person, "DRIVING_LICENCE")
	must(t, err)
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	oneTime, err := hpke.MarshalPublicKey(pub)
	must(t, err)
	consent := []byte(`{"purpose":"ACCOUNT_OPENING","recipient":"nova","claims":["subject_token"],"text":"v1"}`)
	newRequest := func(captureRef string) (institutionreuse.Request, []byte, []byte) {
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		media := []byte("short-video:" + captureRef)
		capture := sha256.Sum256(media)
		_ = s.Institutions.Put(ctx, nova.InstitutionID, institution.KindCapture, captureRef, media)
		return institutionreuse.Request{TenantID: nova.ID, InstitutionID: nova.InstitutionID, Purpose: "ACCOUNT_OPENING",
			Claims: []string{"subject_token"}, ControlDocument: control, CaptureRef: captureRef, CaptureDigest: capture[:],
			Nonce: nonce, RecipientKey: oneTime, ConsentArtefact: consent}, nonce, capture[:]
	}

	intake, err := ovd.NewSourceDocumentVerifier(ovd.NewPGTrustList(s.Pool), "dev")
	must(t, err)
	svc, err := institutionreuse.New(s.Pool, s.Digests, intake, s.Institutions, s.PresentationBinding, standin.ReusePresence{})
	must(t, err)

	// Presence fails before anything of Apex's moves.
	for ref, want := range map[string]string{"spoof-video": institutionreuse.ReasonLivenessFailed,
		"other-person": institutionreuse.ReasonFaceMismatch} {
		r, _, _ := newRequest(ref)
		res, err := svc.Reuse(ctx, r)
		must(t, err)
		if res.Outcome != institutionreuse.OutcomeRefused || res.Reason != want {
			t.Fatalf("%s: %s %s, want REFUSED %s", ref, res.Outcome, res.Reason, want)
		}
	}

	req, nonce, captureDigest := newRequest("live-" + person)
	res, err := svc.Reuse(ctx, req)
	must(t, err)
	if res.Outcome != institutionreuse.OutcomeReleased {
		t.Fatalf("reuse %s (%s), want RELEASED", res.Outcome, res.Reason)
	}
	if replay, err := svc.Reuse(ctx, req); err != nil || replay.Reason != institutionreuse.ReasonReplayed {
		t.Fatalf("a replayed nonce: %+v %v", replay, err)
	}

	// Nova verifies the chain itself, with Apex's status list.
	var listID string
	must(t, s.Pool.QueryRow(ctx, `SELECT status_list_id FROM credentials WHERE credential_id = $1`, credID).Scan(&listID))
	list, err := credential.LatestList(ctx, s.Pool, apex.InstitutionID, listID)
	must(t, err)
	v, err := verifier.New(verifier.Config{Environment: "dev"})
	must(t, err)
	in := verifier.ReuseInput{AudienceInstitutionID: nova.InstitutionID.String(),
		ControlDocument: verifier.SourceDocument{SignedBytes: control.SignedBytes, Signature: control.Signature, KeyID: control.KeyID},
		ConsentArtefact: consent, Nonce: nonce, CaptureDigest: captureDigest,
		Presence: verifier.Presence{Liveness: "PASS", FaceMatch: "PASS"}, OneTimeKey: priv, Package: res.Package,
		Binding: res.Binding, ReceiptSigned: res.Receipt.SignedBytes, ReceiptSig: res.Receipt.Bytes,
		StatusListSigned: list.SignedBytes, StatusListSig: list.Signature}
	snap := s.Snapshot(t)
	got := v.VerifyReuse(in, snap)
	if !got.Accepted {
		t.Fatalf("Nova refused a genuine reuse: %v", got.ReasonCodes)
	}
	if got.IssuerInstitution != apex.InstitutionID.String() || got.Claims["subject_token"] != person || len(got.Claims) != 1 {
		t.Fatalf("released %v from %s", got.Claims, got.IssuerInstitution)
	}

	// Each link, broken, is refused.
	for name, mutate := range map[string]func(*verifier.ReuseInput){
		"another consent":        func(i *verifier.ReuseInput) { i.ConsentArtefact = []byte(`{"purpose":"OTHER"}`) },
		"another nonce":          func(i *verifier.ReuseInput) { i.Nonce = []byte("a-nonce-nova-never-sent") },
		"another capture":        func(i *verifier.ReuseInput) { d := sha256.Sum256([]byte("x")); i.CaptureDigest = d[:] },
		"Nova's presence failed": func(i *verifier.ReuseInput) { i.Presence.FaceMatch = "FAIL" },
		"no status list":         func(i *verifier.ReuseInput) { i.StatusListSigned = nil },
		"a tampered receipt":     func(i *verifier.ReuseInput) { i.ReceiptSig = append([]byte{}, make([]byte, 64)...) },
		"someone else's key": func(i *verifier.ReuseInput) {
			_, stranger, _ := hpke.GenerateKey()
			i.OneTimeKey = stranger
		},
		"a different person's control document": func(i *verifier.ReuseInput) {
			other, _ := s.Source.Fetch(ctx, "c", "someone-else", "DRIVING_LICENCE")
			i.ControlDocument = verifier.SourceDocument{SignedBytes: other.SignedBytes, Signature: other.Signature, KeyID: other.KeyID}
		},
	} {
		broken := in
		mutate(&broken)
		if r := v.VerifyReuse(broken, snap); r.Accepted {
			t.Errorf("%s: accepted", name)
		}
	}

	// Nova accepts, and is given only its own pairwise reference.
	ref, err := svc.Accept(ctx, nova.ID, res.RequestID, institutionreuse.Verdict{Accepted: true})
	must(t, err)
	if len(ref) < 10 || ref[:4] != "rel_" {
		t.Fatalf("relationship reference %q", ref)
	}
}
