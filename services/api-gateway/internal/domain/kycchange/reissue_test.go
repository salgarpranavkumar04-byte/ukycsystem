package kycchange_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/testenv"
)

// signing is an issuer with a customer, a credential, and a change under way.
type signing struct {
	s      *testenv.Stack
	issuer testenv.IssuingTenant
	person string
	block  uuid.UUID
	// credential is what the institution signed before the change.
	credential uuid.UUID
	lineage    uuid.UUID
}

func newSigning(t *testing.T) signing {
	t.Helper()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	person := "reissued-" + uuid.NewString()[:8]
	credential, block := s.Issued(t, issuer, person)
	w := signing{s: s, issuer: issuer, person: person, block: block, credential: credential}
	must(t, s.Pool.QueryRow(context.Background(), `SELECT lineage_id FROM credentials WHERE credential_id = $1`,
		credential).Scan(&w.lineage))
	return w
}

// change records a change and runs its re-verification with the document given.
func (w signing) change(t *testing.T, changeType, claim string, with ...testenv.Document) kycchange.Change {
	t.Helper()
	ctx := context.Background()
	ch, err := w.s.Changes.Detect(ctx, kycchange.DetectRequest{
		TenantID: w.issuer.ID, InstitutionID: w.issuer.InstitutionID, BlockID: w.block,
		Source: kycchange.SourceCustomerRequest, ChangeType: changeType, Claims: []string{claim},
		Principal: "prin_bank", CommandID: uuid.NewString(),
	})
	must(t, err)
	ch, err = w.s.Changes.Advance(ctx, w.issuer.ID, ch.ChangeID)
	must(t, err)
	must(t, w.s.RunSession(t, w.issuer.Tenant, w.person, *ch.SessionID, with...))
	w.s.Follow(t, w.issuer.ID)
	ch, err = w.s.Changes.Read(ctx, w.issuer.ID, ch.ChangeID)
	must(t, err)
	return ch
}

// T-KC-01 and T-KC-02: the successor. A change appends a version and issues a
// new credential naming the old one, at the lineage's next place — and every
// record of what was true before is byte-identical afterwards.
func TestAChangeIssuesASuccessorAndRewritesNothing(t *testing.T) {
	ctx := context.Background()
	w := newSigning(t)

	// Everything the institution had recorded, exactly as it stood.
	before := w.history(t)

	ch := w.change(t, "DOCUMENT_CHANGE", "primary_ovd", testenv.OfType("PAN"))
	if ch.State != kycchange.StateReissuancePending {
		t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
	}
	// The issuance job runs, and the change follows the credential it produced.
	w.s.Sign(t, w.issuer.ID)
	w.s.Follow(t, w.issuer.ID)

	ch, err := w.s.Changes.Read(ctx, w.issuer.ID, ch.ChangeID)
	must(t, err)
	if ch.State != kycchange.StateNewCredentialIssued {
		t.Fatalf("the change ended at %s (%s)", ch.State, ch.Reason)
	}

	var (
		successor  uuid.UUID
		supersedes uuid.UUID
		seq        int
		lineage    uuid.UUID
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT credential_id, supersedes, lineage_seq, lineage_id FROM credentials
		 WHERE block_id = $1 AND supersedes IS NOT NULL`, w.block).Scan(&successor, &supersedes, &seq, &lineage))
	if supersedes != w.credential || seq != 2 || lineage != w.lineage {
		t.Fatalf("the successor supersedes %s at place %d of lineage %s", supersedes, seq, lineage)
	}
	// And the change says which credential succeeded which.
	var predecessor, recorded uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT predecessor, successor FROM kyc_change_credentials WHERE change_id = $1`,
		ch.ChangeID).Scan(&predecessor, &recorded))
	if predecessor != w.credential || recorded != successor {
		t.Errorf("the change records %s superseded by %s", predecessor, recorded)
	}

	// Nothing that existed before the change reads differently now.
	if after := w.history(t); after != before {
		t.Fatalf("history changed:\nbefore %s\nafter  %s", before, after)
	}
}

// The hand-off: KYCIdentityChanged, committed with the change's own last step,
// carrying what the platform needs and nothing about a person.
func TestTheHandoffCarriesTheLineageAndNoValue(t *testing.T) {
	ctx := context.Background()
	w := newSigning(t)
	ch := w.change(t, "DOCUMENT_CHANGE", "primary_ovd", testenv.OfType("PAN"))
	w.s.Sign(t, w.issuer.ID)
	w.s.Follow(t, w.issuer.ID)

	var payload map[string]any
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT payload FROM domain_events
		 WHERE aggregate_id = $1 AND event_type = 'KYCIdentityChanged'`, ch.ChangeID).Scan(&payload))
	for _, field := range []string{"lineage_id", "from_credential_id", "to_credential_id", "from_lineage_seq",
		"to_lineage_seq", "class", "material_change", "changed_claim_names"} {
		if _, ok := payload[field]; !ok {
			t.Errorf("the hand-off carries no %s: %v", field, payload)
		}
	}
	if payload["from_lineage_seq"] != float64(1) || payload["to_lineage_seq"] != float64(2) {
		t.Errorf("the hand-off runs from %v to %v", payload["from_lineage_seq"], payload["to_lineage_seq"])
	}
	if payload["class"] != kycchange.ClassReissued {
		t.Errorf("the hand-off is class %v", payload["class"])
	}
	// Claim names, never a value, and never the customer.
	if strings.Contains(strings.ToLower(payloadText(t, payload)), strings.ToLower(w.person)) {
		t.Errorf("the hand-off names the customer: %v", payload)
	}
}

// T-KC-03: a material change revokes the predecessor as the version is
// appended, and the successor is still issued naming it. Lineage and status are
// recorded separately, so both stay true.
func TestAMaterialChangeRevokesFirstAndSucceedsAfter(t *testing.T) {
	ctx := context.Background()
	w := newSigning(t)
	ch := w.change(t, "DOCUMENT_CHANGE", "primary_ovd", testenv.OfType("PAN"))
	if !ch.Material {
		t.Fatal("replacing the identity document was not material")
	}
	var state, reason string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT c.state, e.reason_code FROM credentials c
		  JOIN credential_status_events e ON e.credential_id = c.credential_id
		 WHERE c.credential_id = $1 ORDER BY e.seq DESC LIMIT 1`, w.credential).Scan(&state, &reason))
	if state != "REVOKED" || reason != "MATERIAL_CHANGE" {
		t.Fatalf("the predecessor is %s (%s) before its successor exists", state, reason)
	}

	w.s.Sign(t, w.issuer.ID)
	w.s.Follow(t, w.issuer.ID)
	var supersedes uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `SELECT supersedes FROM credentials WHERE block_id = $1 AND supersedes IS NOT NULL`,
		w.block).Scan(&supersedes))
	if supersedes != w.credential {
		t.Errorf("the successor supersedes %s", supersedes)
	}
	// Revoked it stays: a successor does not make a revoked credential
	// superseded, because it was not replaced — it was contradicted.
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`, w.credential).Scan(&state))
	if state != "REVOKED" {
		t.Errorf("the revoked predecessor became %s", state)
	}
}

// §D.3's non-material branch — the predecessor stays ACTIVE until its
// successor exists, and then becomes SUPERSEDED — is **not reachable from a KYC
// change in Phase 1**, and this is where that is recorded rather than quietly
// left untested.
//
// A change re-issues only what carries a claim that changed. In Phase 1 a
// block's claims come from stand-in documents, which carry a subject and the
// document's own references and nothing else: legal_name, date_of_birth and
// address are never populated. So the only claims that can differ are
// subject_token and primary_ovd, both material, and ovd_references, which
// cannot change on its own — a session fetches one document (its
// SOURCE_DOCUMENT_FETCH consent is unique per session), so a refresh that
// brings a different document changes the primary too.
//
// The branch itself is implemented and tested where it can be: the issuance
// pipeline supersedes an ACTIVE or SUSPENDED predecessor and leaves a REVOKED
// one revoked (credential's own re-issuance test), and the material path is
// proved end to end above. A provider that yields an address — Phase 3's, or
// an institution-OSV upload — makes the change-level path reachable, and the
// sprint plan carries it.
func TestTheNonMaterialBranchIsNotReachableYet(t *testing.T) {
	ctx := context.Background()
	w := newSigning(t)
	ch := w.change(t, "CONTACT_CHANGE", "subject_token", testenv.AsPerson("renamed-"+uuid.NewString()[:8]))
	if !ch.Material {
		t.Fatalf("a claim changed without being material (%v) — the non-material path is now "+
			"reachable from a change, and TestANonMaterialChangeSupersedes… should be written",
			ch.ChangedClaims)
	}
	// A refresh that finds nothing different changes nothing, so there is
	// nothing to re-issue at all: the other end of the same fact.
	same := newSigning(t)
	unchanged := same.change(t, "CONTACT_CHANGE", "subject_token")
	if unchanged.State != kycchange.StateNoReissuance || len(unchanged.ChangedClaims) != 0 {
		t.Fatalf("a refresh that found nothing different left the change at %s with %v",
			unchanged.State, unchanged.ChangedClaims)
	}
	var state string
	must(t, same.s.Pool.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`,
		same.credential).Scan(&state))
	if state != "ACTIVE" {
		t.Errorf("the credential is %s after a change that changed nothing", state)
	}
}

// An issuance the institution cannot make is the issuer's to clear: the change
// says so, stops, and is retried once it can.
func TestAFailedReissuanceIsTheIssuersToRetry(t *testing.T) {
	ctx := context.Background()
	w := newSigning(t)
	// The institution's agent is gone: nothing can sign.
	w.s.Agents().Remove(w.issuer.InstitutionID)

	ch := w.change(t, "DOCUMENT_CHANGE", "primary_ovd", testenv.OfType("PAN"))
	if ch.State != kycchange.StateReissuancePending {
		t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
	}
	w.s.Sign(t, w.issuer.ID)
	w.s.Follow(t, w.issuer.ID)
	ch, err := w.s.Changes.Read(ctx, w.issuer.ID, ch.ChangeID)
	must(t, err)
	if ch.State != kycchange.StateReissuanceFailed {
		t.Fatalf("a re-issuance nothing could sign left the change at %s", ch.State)
	}
	// The reason is the job's own, not a generic one: what stopped the
	// signature is what the issuer has to clear.
	var jobReason string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT failure_reason FROM issuance_jobs WHERE block_id = $1 AND state = 'FAILED'
		 ORDER BY created_at DESC LIMIT 1`, w.block).Scan(&jobReason))
	if ch.Reason != jobReason {
		t.Errorf("the change says %q where the job says %q", ch.Reason, jobReason)
	}

	// The agent is back, and the issuer retries.
	w.s.Agents().Add(t, w.issuer.InstitutionID, "dev", w.issuer.CredentialKey, w.issuer.StatusKey)
	ch, err = w.s.Changes.Retry(ctx, w.issuer.ID, ch.ChangeID,
		applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_bank"}, uuid.NewString())
	must(t, err)
	if ch.State != kycchange.StateReissuancePending {
		t.Fatalf("the retried change is %s (%s)", ch.State, ch.Reason)
	}
	w.s.Sign(t, w.issuer.ID)
	w.s.Follow(t, w.issuer.ID)
	ch, err = w.s.Changes.Read(ctx, w.issuer.ID, ch.ChangeID)
	must(t, err)
	if ch.State != kycchange.StateNewCredentialIssued {
		t.Fatalf("the retried change ended at %s (%s)", ch.State, ch.Reason)
	}
}

// history is what the institution had already recorded about this customer, as
// it must still read after a change: version 1 with its claims exactly as
// sealed, the credential's own immutable bytes and its place in the lineage,
// and the decision and evidence that version rests on.
//
// A credential's status is not in it. Status is a projection of an append-only
// event log — a material change revokes the predecessor, which is a new event
// rather than a rewrite — and what must not change is what the credential
// states, which is its bytes.
func (w signing) history(t *testing.T) string {
	t.Helper()
	var out string
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT concat_ws('|',
		  (SELECT v.claim_names::text || ':' || md5(v.claims_ct) || ':' || v.material_change::text
		            || ':' || v.changed_claim_names::text || ':' || v.source_session_id || ':' || v.source_decision_id
		     FROM identity_block_versions v WHERE v.block_id = $1 AND v.version_no = 1),
		  (SELECT c.credential_id || ':' || encode(c.credential_digest, 'hex') || ':' || md5(c.signed_bytes)
		            || ':' || encode(c.signature, 'hex') || ':' || c.lineage_seq || ':' || c.lineage_id
		            || ':' || coalesce(c.supersedes::text, '-') || ':' || c.issued_at
		     FROM credentials c WHERE c.credential_id = $2),
		  (SELECT string_agg(d.decision_id || ':' || d.outcome || ':' || d.state, ',' ORDER BY d.decision_id)
		     FROM decisions d JOIN identity_block_versions v ON v.source_decision_id = d.decision_id
		    WHERE v.block_id = $1 AND v.version_no = 1),
		  (SELECT string_agg(e.evidence_id || ':' || e.result, ',' ORDER BY e.evidence_id)
		     FROM evidence e JOIN identity_block_versions v ON e.evidence_id = ANY(v.evidence_ids)
		    WHERE v.block_id = $1 AND v.version_no = 1))`,
		w.block, w.credential).Scan(&out))
	return out
}

// payloadText is an event payload as one string, for asking whether anything of
// the customer is in it.
func payloadText(t *testing.T, payload map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	must(t, err)
	return string(raw)
}

// A bank that has stopped issuing credentials still re-verifies its customers,
// and a change that needs a successor cannot have one: the change says so, with
// the reason the issuer can act on, and the predecessor is left as the version
// left it.
func TestAChangeUnderAPolicyThatNoLongerIssuesFails(t *testing.T) {
	ctx := context.Background()
	w := newSigning(t)
	// The institution's new policy issues nothing. Its next refresh decides
	// under that policy, and so does the re-issuance the change asks for.
	w.s.Relying(t, w.issuer.Tenant, "policy-v2.0.0", "")

	ch := w.change(t, "DOCUMENT_CHANGE", "primary_ovd", testenv.OfType("PAN"))
	if ch.State != kycchange.StateReissuanceFailed {
		t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
	}
	if ch.Reason == "" || ch.Reason == kycchange.ReasonReissuanceFailed {
		t.Errorf("the failure says %q rather than what the issuer must fix", ch.Reason)
	}
	// What the change was going to replace is on the record either way, so the
	// retry knows what it is continuing.
	var predecessor uuid.UUID
	var successor *uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT predecessor, successor FROM kyc_change_credentials WHERE change_id = $1`,
		ch.ChangeID).Scan(&predecessor, &successor))
	if predecessor != w.credential || successor != nil {
		t.Errorf("the change records %s superseded by %v", predecessor, successor)
	}
}

// A deployment that issues nothing at all — no agent, no issuer — is the same
// answer in a different place: a change that needs a successor ends failed
// rather than waiting for one nobody can make.
func TestAChangeWhereNothingIssuesFails(t *testing.T) {
	ctx := context.Background()
	w := newSigning(t)
	w.s.Changes.WithReissuer(nil)

	ch := w.change(t, "DOCUMENT_CHANGE", "primary_ovd", testenv.OfType("PAN"))
	if ch.State != kycchange.StateReissuanceFailed || ch.Reason != kycchange.ReasonNoIssuer {
		t.Fatalf("the change is %s (%s)", ch.State, ch.Reason)
	}
	// And a retry while nothing issues says the same thing rather than hanging.
	_, err := w.s.Changes.Retry(ctx, w.issuer.ID, ch.ChangeID,
		applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_bank"}, uuid.NewString())
	if err == nil || !strings.Contains(err.Error(), kycchange.ReasonNoIssuer) {
		t.Fatalf("the retry answered %v", err)
	}
	after, err := w.s.Changes.Read(ctx, w.issuer.ID, ch.ChangeID)
	must(t, err)
	if after.State != kycchange.StateReissuanceFailed {
		t.Errorf("the change is %s after a retry that could not run", after.State)
	}
}

// A change that is not waiting for a successor is not retried: there is nothing
// to retry, and saying so is better than moving a record that was finished.
func TestOnlyAFailedReissuanceIsRetried(t *testing.T) {
	ctx := context.Background()
	w := newSigning(t)
	ch := w.change(t, "CONTACT_CHANGE", "subject_token")

	_, err := w.s.Changes.Retry(ctx, w.issuer.ID, ch.ChangeID,
		applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_bank"}, uuid.NewString())
	if err == nil || !strings.Contains(err.Error(), kycchange.ReasonNotRetriable) {
		t.Fatalf("a change in %s was retried: %v", ch.State, err)
	}
	after, err := w.s.Changes.Read(ctx, w.issuer.ID, ch.ChangeID)
	must(t, err)
	if after.State != ch.State || after.Version != ch.Version {
		t.Errorf("the refused retry moved the change from %s (v%d) to %s (v%d)",
			ch.State, ch.Version, after.State, after.Version)
	}
}
