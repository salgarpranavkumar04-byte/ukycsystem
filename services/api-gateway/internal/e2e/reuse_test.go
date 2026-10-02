//go:build dev

package e2e_test

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/testenv"
	"ukyc/services/api-gateway/internal/verifier"
)

// E2E-02: the product's central proposition, in one run.
//
// A person verified once at Bank A is accepted by Bank B, with the holder in
// the middle, and the reliance that results is Bank B's own record. The six
// things that must be true of it are written out in
// [15 §42.12.1](../../../../docs/phase-1/15-testing-strategy.md) as assertions
// A–F, and each is asserted below under its own letter.
//
// The HTTP surface of this path is driven out of process, with real binaries
// and the gateway's own timers, by `scripts/drills/transfer.sh` and
// `scripts/drills/reuse.sh`. This test exists because those are run by hand:
// it puts the whole flow in `verify.sh`, so a change that breaks any part of it
// fails on the commit that makes it rather than at the next drill.
func TestE2E02APersonVerifiedAtBankAIsAcceptedByBankB(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "e2e02-" + uuid.NewString()[:8]

	// Bank A verifies the person and issues; the holder presents to Bank B,
	// consents and is verified; Bank B collects the delivery.
	delivered := s.Delivered(t, issuer, relier, person)
	received := s.Retrieve(t, relier, delivered.TransferID)

	// ---------------------------------------------------------------- A
	// Bank B verifies for itself, from what it was handed plus the registry:
	// the issuer's signed bytes, the transparency receipt, a snapshot and the
	// published status list. The verifier used here is the isolated package —
	// it cannot reach a domain or a database at all, which `depguard` and
	// T-SIG-16 enforce — so a pass here is a statement about the credential,
	// not about the platform that delivered it.
	v, err := verifier.New(verifier.Config{Environment: "dev", Version: "ukyc-verifier-v1"})
	must(t, err)
	snap := s.Snapshot(t)
	res := v.Verify(verifier.Envelope{
		Signed: received.Credential.Signed, Sig: decodeB64(t, received.Credential.Sig),
		ReceiptSigned: received.Receipt.Signed, ReceiptSig: decodeB64(t, received.Receipt.Sig),
	}, snap)
	if res.Verdict != verifier.Valid || res.Payload == nil {
		t.Fatalf("A: Bank B's own verification says %s %v", res.Verdict, res.ReasonCodes)
	}
	if res.IssuerInstitution != issuer.InstitutionID.String() {
		t.Fatalf("A: the credential names issuer %s, want %s", res.IssuerInstitution, issuer.InstitutionID)
	}
	list, err := credential.LatestList(ctx, s.Pool, issuer.InstitutionID, res.Payload.Status.ListID)
	must(t, err)
	if st := v.Status(*res.Payload, issuer.InstitutionID.String(), list.SignedBytes, list.Signature, snap); st.Verdict != verifier.Valid ||
		st.Status != verifier.StatusActive {
		t.Fatalf("A: the status Bank B reads is %s %s %v", st.Verdict, st.Status, st.ReasonCodes)
	}
	if reason, err := v.Validity(*res.Payload); err != nil {
		t.Fatalf("A: validity %s: %v", reason, err)
	}
	// And the platform's own findings agree, recorded against the transfer.
	for _, typ := range []string{"CREDENTIAL_AUTHENTICITY", "CREDENTIAL_VALIDITY"} {
		if n := count(t, s, `SELECT count(*) FROM evidence WHERE transfer_session_id = $1
			 AND evidence_type = $2 AND result = 'PASS'`, delivered.TransferID, typ); n != 1 {
			t.Fatalf("A: %d PASS findings of %s", n, typ)
		}
	}

	// ---------------------------------------------------------------- B
	// The consent is the text the holder was shown: one disclosure consent,
	// bound to its artefact by digest, consumed exactly once — by the
	// authorization that released the claims — and never by anything else.
	var (
		consentID             uuid.UUID
		state, consentType    string
		consumedBy            *uuid.UUID
		artefactDigest        []byte
		grantedAt, verifiedAt *string
	)
	must(t, s.Pool.QueryRow(ctx, `
		SELECT c.consent_id, c.state, c.consent_type, c.consumed_by, c.artefact_digest,
		       c.granted_at::text,
		       (SELECT max(e.recorded_at)::text FROM evidence e
		         WHERE e.transfer_session_id = c.transfer_session_id AND e.evidence_type = 'HOLDER_MATCH')
		  FROM consents c
		 WHERE c.transfer_session_id = $1 AND c.consent_type = 'TRANSFER_DISCLOSURE'`,
		delivered.TransferID).Scan(&consentID, &state, &consentType, &consumedBy, &artefactDigest, &grantedAt, &verifiedAt))
	if state != "CONSUMED" {
		t.Fatalf("B: the consent is %s, want CONSUMED", state)
	}
	if len(artefactDigest) == 0 {
		t.Fatal("B: the consent is bound to no artefact digest")
	}
	var authorizationID uuid.UUID
	must(t, s.Pool.QueryRow(ctx, `SELECT authorization_id FROM authorizations WHERE transfer_session_id = $1`,
		delivered.TransferID).Scan(&authorizationID))
	if consumedBy == nil || *consumedBy != authorizationID {
		t.Fatalf("B: the consent was consumed by %v, not by its authorization %s", consumedBy, authorizationID)
	}
	if grantedAt == nil || verifiedAt == nil || *grantedAt < *verifiedAt {
		t.Fatalf("B: the consent was granted at %v, before the holder was verified at %v", grantedAt, verifiedAt)
	}
	if n := count(t, s, `SELECT count(*) FROM consents WHERE transfer_session_id = $1
		 AND consent_type = 'TRANSFER_DISCLOSURE'`, delivered.TransferID); n != 1 {
		t.Fatalf("B: %d disclosure consents for one presentation", n)
	}

	// ---------------------------------------------------------------- C
	// One capture, two findings — and neither taken before the credential was
	// known to be worth presenting (invariant I3).
	rows, err := s.Pool.Query(ctx, `
		SELECT evidence_type, capture_id, recorded_at::text FROM evidence
		 WHERE transfer_session_id = $1 AND evidence_type IN ('LIVENESS', 'HOLDER_MATCH')
		 ORDER BY recorded_at`, delivered.TransferID)
	must(t, err)
	captures := map[string]uuid.UUID{}
	var earliestBiometric string
	for rows.Next() {
		var typ, at string
		var capture *uuid.UUID
		must(t, rows.Scan(&typ, &capture, &at))
		if capture == nil {
			t.Fatalf("C: the %s finding names no capture", typ)
		}
		captures[typ] = *capture
		if earliestBiometric == "" {
			earliestBiometric = at
		}
	}
	rows.Close()
	if len(captures) != 2 {
		t.Fatalf("C: %d biometric findings, want liveness and a 1:1 match", len(captures))
	}
	if captures["LIVENESS"] != captures["HOLDER_MATCH"] {
		t.Fatalf("C: the match was computed over capture %s and the liveness over %s; that is the split capture",
			captures["HOLDER_MATCH"], captures["LIVENESS"])
	}
	var validatedAt string
	must(t, s.Pool.QueryRow(ctx, `SELECT max(recorded_at)::text FROM evidence
		 WHERE transfer_session_id = $1 AND evidence_type = 'CREDENTIAL_VALIDITY'`,
		delivered.TransferID).Scan(&validatedAt))
	if earliestBiometric < validatedAt {
		t.Fatalf("C: a capture was taken at %s, before the credential was validated at %s (I3)",
			earliestBiometric, validatedAt)
	}

	// ---------------------------------------------------------------- D
	// Only what was asked for, released after the re-checks, and sealed under
	// Bank B's own key. The claims Bank B holds are its own copy; the issuer's
	// disclosures are untouched.
	asked := []string{"subject_token"}
	for _, c := range received.Claims {
		if !slices.Contains(asked, c.Name) {
			t.Fatalf("D: Bank B was given %q, which it did not ask for", c.Name)
		}
	}
	if len(received.Claims) != len(asked) {
		t.Fatalf("D: Bank B asked for %v and received %d claims", asked, len(received.Claims))
	}
	// Minimality can only be *shown* if there was something to withhold, and
	// in Phase 1B there is not: a block is built by `sessionClaims` from
	// `ovd.Claims`, which carries a document type, a subject token, a number
	// and dates — no name and no date of birth — so every credential carries
	// exactly one disclosable claim however many the policy permits.
	//
	// The machinery for selective disclosure is built and unit-tested (per-claim
	// salted commitments, per-claim assurance, the requested-claims
	// intersection); what is missing is an end-to-end case where a claim is
	// actually left behind. Recorded as a gap in the gate's evidence rather
	// than papered over: see the Sprint 1.9 plan and R-23 in `17`.
	//
	// This assertion is written so that it starts biting the day a block can
	// hold two claims. It fails if the credential grows richer without this
	// test being told to ask for a subset — which is exactly when minimal
	// disclosure becomes testable and should be tested.
	held := claimNames(t, res.Payload)
	if len(held) != 1 {
		t.Fatalf("D: the credential now carries %v. Minimal disclosure is testable at last: "+
			"ask for a strict subset here and assert the rest was withheld.", held)
	}
	var deliveryState, authState, transferState string
	must(t, s.Pool.QueryRow(ctx, `
		SELECT d.state, a.state, t.state
		  FROM deliveries d
		  JOIN authorizations a ON a.transfer_session_id = d.transfer_session_id
		  JOIN credential_transfer_sessions t ON t.transfer_session_id = d.transfer_session_id
		 WHERE d.transfer_session_id = $1`, delivered.TransferID).Scan(&deliveryState, &authState, &transferState))
	if deliveryState != "MATERIALIZED" || authState != "EXERCISED" || transferState != "DELIVERED" {
		t.Fatalf("D: delivery %s, authorization %s, transfer %s", deliveryState, authState, transferState)
	}
	var claimsDEK string
	var relierTenant uuid.UUID
	must(t, s.Pool.QueryRow(ctx, `SELECT claims_dek_id, tenant_id FROM delivered_claims
		 WHERE transfer_session_id = $1`, delivered.TransferID).Scan(&claimsDEK, &relierTenant))
	if relierTenant != relier.ID {
		t.Fatalf("D: Bank B's claims are held in tenant %s, not its own %s", relierTenant, relier.ID)
	}
	if n := count(t, s, `SELECT count(*) FROM delivered_claims WHERE transfer_session_id = $1
		 AND tenant_id = $2`, delivered.TransferID, issuer.ID); n != 0 {
		t.Fatal("D: the issuer holds a copy of what was delivered")
	}

	// ---------------------------------------------------------------- E
	// Bank B decides for itself, and the reliance is one record with one
	// provenance.
	created, err := s.Orchestrator.CreateReuseSession(ctx, onboarding.ReuseRequest{
		TenantID: relier.ID, InstitutionID: relier.InstitutionID, TransferID: delivered.TransferID,
		Subtype: onboarding.SubtypeClaims, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	if step := s.Drive(t, relier, created.SessionID); step.To != "VERIFIED" {
		t.Fatalf("E: Bank B's reuse session ended %s", step.To)
	}
	var sessionState, outcome, blockState string
	must(t, s.Pool.QueryRow(ctx, `
		SELECT s.state, d.outcome, b.state
		  FROM verification_sessions s
		  JOIN decisions d ON d.session_id = s.session_id AND d.state = 'FINAL'
		  JOIN identity_blocks b ON b.block_id = $2
		 WHERE s.session_id = $1`, created.SessionID, created.BlockID).Scan(&sessionState, &outcome, &blockState))
	if sessionState != "VERIFIED" || outcome != "VERIFIED" || blockState != "ACTIVE" {
		t.Fatalf("E: session %s, decision %s, Bank B's block %s", sessionState, outcome, blockState)
	}
	var linkID uuid.UUID
	var linkState string
	must(t, s.Pool.QueryRow(ctx, `SELECT link_id, state FROM reliance_links WHERE relier_block_id = $1`,
		created.BlockID).Scan(&linkID, &linkState))
	if linkState != "ACTIVE" {
		t.Fatalf("E: the reliance link is %s", linkState)
	}
	if n := count(t, s, `SELECT count(*) FROM reliance_links WHERE relier_block_id = $1`, created.BlockID); n != 1 {
		t.Fatalf("E: %d links for one reliance", n)
	}
	var basisTransfer, basisReuse uuid.UUID
	if n := count(t, s, `SELECT count(*) FROM reliance_link_basis WHERE link_id = $1`, linkID); n != 1 {
		t.Fatalf("E: %d basis rows for one presentation", n)
	}
	must(t, s.Pool.QueryRow(ctx, `SELECT transfer_session_id, reuse_session_id FROM reliance_link_basis
		 WHERE link_id = $1`, linkID).Scan(&basisTransfer, &basisReuse))
	if basisTransfer != delivered.TransferID || basisReuse != created.SessionID {
		t.Fatalf("E: the link rests on transfer %s and session %s", basisTransfer, basisReuse)
	}

	// ---------------------------------------------------------------- F
	// Bank A learns nothing. Not a row in its tenant names the relier, its
	// institution or its tenant — searched as text, so a name buried in a
	// payload or a reason code is found too.
	for _, q := range []struct{ what, sql string }{
		{"a domain event", `SELECT count(*) FROM domain_events WHERE tenant_id = $1 AND payload::text LIKE $2`},
		{"an audit record", `SELECT count(*) FROM audit_records WHERE tenant_id = $1 AND
			(coalesce(reason_codes::text, '') || coalesce(actor_id, '') || coalesce(target_id, '')) LIKE $2`},
	} {
		for _, needle := range []string{"%" + relier.ID.String() + "%", "%" + relier.InstitutionID.String() + "%"} {
			if n := count(t, s, q.sql, issuer.ID, needle); n != 0 {
				t.Fatalf("F: %d of %s in Bank A's tenant names the relier (%s)", n, q.what, needle)
			}
		}
	}
	for _, table := range []string{"reliance_links", "reliance_routes", "institution_notices", "deliveries",
		"delivered_claims", "authorizations"} {
		if n := count(t, s, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, issuer.ID); n != 0 {
			t.Fatalf("F: Bank A's tenant holds %d rows of %s", n, table)
		}
	}
	// The transfer's own records are the platform's, not the issuer's.
	if n := count(t, s, `SELECT count(*) FROM credential_transfer_sessions WHERE tenant_id = $1`, issuer.ID); n != 0 {
		t.Fatal("F: the issuer's tenant holds the transfer")
	}

	// Both banks' audit chains still verify after all of it.
	for _, tenant := range []uuid.UUID{issuer.ID, relier.ID, s.Platform} {
		if err := audittest.VerifyTenant(t, s.Pool, tenant); err != nil {
			t.Fatalf("audit chain for %s: %v", tenant, err)
		}
	}
}

// claimNames is what the credential actually carries, which decides whether
// minimal disclosure is demonstrable at all.
func claimNames(t *testing.T, p *portable.Payload) []string {
	t.Helper()
	if p == nil {
		t.Fatal("no payload")
	}
	out := make([]string, 0, len(p.Assurance.Claims))
	for _, c := range p.Assurance.Claims {
		out = append(out, c.Name)
	}
	slices.Sort(out)
	return out
}

func decodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	return b
}

func count(t *testing.T, s *testenv.Stack, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := s.Pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("count: %v\n%s", err, sql)
	}
	return n
}
