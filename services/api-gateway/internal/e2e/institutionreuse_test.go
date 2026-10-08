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
	credID, blockID := s.Issued(t, apex, person)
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

	// Step 10 — Apex re-verifies after a KYC change and re-issues. Nova is told,
	// collects the successor from Apex sealed to a new one-time key, and checks
	// it continues what it relied on. Apex is never told who relies on it.
	changed := "changed-" + uuid.NewString()[:8]
	s.Change(t, apex, blockID, "CONTACT_CHANGE", "subject_token", testenv.AsPerson(changed))
	s.Sign(t, apex.ID)
	s.Follow(t, apex.ID)
	must(t, s.Publish(t, apex.ID))
	if n, err := svc.Propagate(ctx); err != nil || n != 1 {
		t.Fatalf("propagate: %d notices, %v", n, err)
	}
	notices, err := svc.Notices(ctx, nova.ID, true, 10)
	must(t, err)
	if len(notices) != 1 || notices[0].Kind != institutionreuse.ChangeSuperseded || notices[0].RelationshipRef != ref {
		t.Fatalf("notices %+v", notices)
	}
	pub2, priv2, err := hpke.GenerateKey()
	must(t, err)
	key2, err := hpke.MarshalPublicKey(pub2)
	must(t, err)
	nonce2 := make([]byte, 32)
	_, _ = rand.Read(nonce2)
	ch, err := svc.ReleaseChange(ctx, institutionreuse.ChangeRequest{TenantID: nova.ID, NoticeID: notices[0].NoticeID,
		Nonce: nonce2, RecipientKey: key2})
	must(t, err)
	if ch.Outcome != institutionreuse.OutcomeReleased {
		t.Fatalf("change release: %s %s", ch.Outcome, ch.Reason)
	}
	var successorList string
	must(t, s.Pool.QueryRow(ctx, `SELECT status_list_id FROM credentials WHERE supersedes = $1`, credID).Scan(&successorList))
	list2, err := credential.LatestList(ctx, s.Pool, apex.InstitutionID, successorList)
	must(t, err)
	changeIn := verifier.ChangeInput{AudienceInstitutionID: nova.InstitutionID.String(), PredecessorCredential: got.Credential,
		ConsentArtefact: consent, Nonce: nonce2, OneTimeKey: priv2, Package: ch.Package,
		Binding: ch.Binding, ReceiptSigned: ch.Receipt.SignedBytes, ReceiptSig: ch.Receipt.Bytes,
		StatusListSigned: list2.SignedBytes, StatusListSig: list2.Signature}
	// A verifier holds the registry head it accepted; this test hands it a whole
	// new snapshot rather than the increment a relier fetches, so it starts one.
	snap = s.Snapshot(t)
	v, err = verifier.New(verifier.Config{Environment: "dev"})
	must(t, err)
	if r := v.VerifyChange(changeIn, snap); !r.Accepted || r.Claims["subject_token"] != changed {
		t.Fatalf("Nova refused a genuine successor: %v", r.ReasonCodes)
	}
	for name, mutate := range map[string]func(*verifier.ChangeInput){
		"another nonce":        func(i *verifier.ChangeInput) { i.Nonce = []byte("not-the-nonce-nova-sent") },
		"another consent":      func(i *verifier.ChangeInput) { i.ConsentArtefact = []byte(`{}`) },
		"another predecessor":  func(i *verifier.ChangeInput) { i.PredecessorCredential = []byte(`{"payload":{}}`) },
		"another audience":     func(i *verifier.ChangeInput) { i.AudienceInstitutionID = apex.InstitutionID.String() },
		"the original package": func(i *verifier.ChangeInput) { i.Package, i.Binding, i.OneTimeKey = res.Package, res.Binding, priv },
	} {
		broken := changeIn
		mutate(&broken)
		if r := v.VerifyChange(broken, snap); r.Accepted {
			t.Errorf("change with %s: accepted", name)
		}
	}
	if again, err := svc.ReleaseChange(ctx, institutionreuse.ChangeRequest{TenantID: nova.ID, NoticeID: notices[0].NoticeID,
		Nonce: nonce2, RecipientKey: key2}); err != nil || again.Reason != institutionreuse.ReasonNoticeNotReleasable {
		t.Fatalf("a notice released twice: %+v %v", again, err)
	}
	must(t, svc.Acknowledge(ctx, nova.ID, notices[0].NoticeID))
	if n, err := svc.Propagate(ctx); err != nil || n != 0 {
		t.Fatalf("after acknowledgement: %d new notices, %v", n, err)
	}
}
