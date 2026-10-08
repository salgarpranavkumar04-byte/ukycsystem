//go:build dev

package e2e_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/testenv"
	"ukyc/services/api-gateway/internal/verifier"
)

// E2E-06: the customer's verified information changes after it has been
// verified, signed and relied upon.
//
// The hard part is not issuing a new credential. It is that the old one was
// *true* when it was issued, and Bank B made a decision on it, and neither of
// those facts may be edited. So the run checks the two halves together: Bank B
// ends up holding the successor, and everything that was ever written about the
// predecessor is byte-for-byte what it was.
func TestE2E06AMaterialChangeReachesTheRelierAndRewritesNothing(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t).AllowingUpdates()
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, true)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)

	person := "e2e06-" + uuid.NewString()[:8]
	relied := s.Linked(t, issuer, relier, person)

	// What the record said before anything changed. This is the evidence that
	// nothing was rewritten, so it is taken before, not reconstructed after.
	before := credentialBytes(t, s, relied.CredentialID)
	versionsBefore := count(t, s, `SELECT count(*) FROM identity_block_versions WHERE block_id = $1`, relied.BlockID)
	decisionBefore := currentDecision(t, s, relier.ID, relied.SessionID)

	// ---- Bank A records the change, re-verifies what it touches, and issues
	// the successor.
	s.Change(t, issuer, relied.BlockID, "CONTACT_CHANGE", "subject_token",
		testenv.AsPerson("e2e06-changed-"+uuid.NewString()[:8]))
	s.Sign(t, issuer.ID)
	s.Follow(t, issuer.ID)
	must(t, s.Publish(t, issuer.ID))

	// The block has a new version; the predecessor is revoked because the
	// change was material; the successor names what it replaces and sits one
	// place further along the lineage.
	if n := count(t, s, `SELECT count(*) FROM identity_block_versions WHERE block_id = $1`,
		relied.BlockID); n != versionsBefore+1 {
		t.Fatalf("%d block versions, want %d — a change appends a version", n, versionsBefore+1)
	}
	var predecessorState string
	must(t, s.Pool.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`,
		relied.CredentialID).Scan(&predecessorState))
	if predecessorState != "REVOKED" {
		t.Fatalf("after a material change the predecessor is %s, want REVOKED", predecessorState)
	}
	var successor uuid.UUID
	var successorSeq, predecessorSeq int
	must(t, s.Pool.QueryRow(ctx, `
		SELECT c.credential_id, c.lineage_seq, p.lineage_seq
		  FROM credentials c JOIN credentials p ON p.credential_id = c.supersedes
		 WHERE c.supersedes = $1`, relied.CredentialID).Scan(&successor, &successorSeq, &predecessorSeq))
	if successorSeq != predecessorSeq+1 {
		t.Fatalf("the successor is at %d and its predecessor at %d", successorSeq, predecessorSeq)
	}

	// ---- The platform works out who relied, and the relier is told. Bank A
	// is not part of this and does not learn of it.
	s.Propagate(t, issuer.ID, s.Platform)
	notices, err := s.Propagations.List(ctx, relier.ID, true)
	must(t, err)
	if len(notices) != 1 {
		t.Fatalf("%d change notifications for one change", len(notices))
	}
	notice := notices[0]
	if notice.LinkID != relied.LinkID {
		t.Fatalf("the notification is about link %s, want %s", notice.LinkID, relied.LinkID)
	}

	// ---- The relier collects the successor under the standing permission the
	// holder gave, and verifies it for itself — it does not take the
	// platform's word that this is the same person's newer credential.
	update, err := s.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
		TenantID: relier.ID, InstitutionID: relier.InstitutionID, NotificationID: notice.NotificationID,
		Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	_, _, err = s.Registry.IssueCheckpoint(ctx)
	must(t, err)
	v, err := verifier.New(verifier.Config{Environment: "dev", Version: "ukyc-verifier-v1"})
	must(t, err)
	res := v.Verify(verifier.Envelope{
		Signed: update.Credential.Signed, Sig: decodeB64(t, update.Credential.Sig),
		ReceiptSigned: update.Receipt.Signed, ReceiptSig: decodeB64(t, update.Receipt.Sig),
	}, s.Snapshot(t))
	if res.Verdict != verifier.Valid || res.Payload == nil {
		t.Fatalf("the relier's own verification of the successor: %s %v", res.Verdict, res.ReasonCodes)
	}
	if res.Payload.Supersedes == "" {
		t.Fatal("the successor names no predecessor, so nothing proves it continues the lineage")
	}

	// ---- The relier says what it did, and that is what the platform records
	// it as holding.
	if _, err := s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: relier.ID, NotificationID: notice.NotificationID, Outcome: "APPLIED", LineageSeq: successorSeq,
		Principal: "prin_relier", CommandID: uuid.NewString()}); err != nil {
		t.Fatalf("Acknowledge: %v", err)
	}
	applied, err := s.Propagations.AppliedState(ctx, relier.ID, relied.LinkID)
	must(t, err)
	if applied.AppliedLineageSeq != successorSeq {
		t.Fatalf("the relier is recorded at %d, want the successor's %d", applied.AppliedLineageSeq, successorSeq)
	}

	// ---- And nothing was rewritten. The predecessor's signed bytes are the
	// same bytes; the decision Bank B made on it still says what it said.
	if after := credentialBytes(t, s, relied.CredentialID); after != before {
		t.Fatal("the predecessor's signed bytes changed; a revocation is a new fact, not an edit")
	}
	if after := currentDecision(t, s, relier.ID, relied.SessionID); after != decisionBefore {
		t.Fatalf("Bank B's decision changed from %q to %q; a decision is superseded, never edited",
			decisionBefore, after)
	}
	for _, needle := range []string{relier.ID.String(), relier.InstitutionID.String(), relied.LinkID.String()} {
		if n := count(t, s, `SELECT count(*) FROM audit_records WHERE tenant_id = $1
			 AND (coalesce(target_id,'') || coalesce(actor_id,'') || coalesce(reason_codes::text,'')) LIKE $2`,
			issuer.ID, "%"+needle+"%"); n != 0 {
			t.Fatalf("Bank A's audit trail names %s", needle)
		}
	}
	for _, tenant := range []uuid.UUID{issuer.ID, relier.ID, s.Platform} {
		if err := audittest.VerifyTenant(t, s.Pool, tenant); err != nil {
			t.Fatalf("audit chain for %s: %v", tenant, err)
		}
	}
}

// E2E-07: the holder takes their consent back after the claims were delivered.
//
// What is already delivered cannot be unsent, and pretending otherwise would
// be a lie. What withdrawal does mean is that the reliance stops: Bank B keeps
// what it has, for as long as its own law says it must, and receives nothing
// further about that person — no updates, no notices, no successor. The test
// asserts both halves, because either alone would be the wrong promise.
func TestE2E07AWithdrawalEndsTheRelianceAndKeepsWhatWasDelivered(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t).AllowingUpdates()
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, true)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)

	person := "e2e07-" + uuid.NewString()[:8]
	relied := s.Linked(t, issuer, relier, person)
	deliveredBefore := count(t, s, `SELECT count(*) FROM delivered_claims WHERE transfer_session_id = $1`,
		relied.TransferID)
	if deliveredBefore != 1 {
		t.Fatalf("%d delivered claim rows before the withdrawal", deliveredBefore)
	}

	// ---- The holder withdraws.
	must(t, s.Deliveries.WithdrawConsent(ctx, relied.Holder.Holder, uuid.NewString()))
	s.Route(t, relier.ID, issuer.ID, s.Platform)

	// The reliance is kept, not deleted, with a date on it: a record held for
	// no stated period is a record held forever.
	if state := linkState(t, s, relied.LinkID); state != string(reliance.StateRetentionOnly) {
		t.Fatalf("after the withdrawal the reliance is %s", state)
	}
	var retention *string
	must(t, s.Pool.QueryRow(ctx, `SELECT retention_until::text FROM reliance_links WHERE link_id = $1`,
		relied.LinkID).Scan(&retention))
	if retention == nil {
		t.Fatal("the kept reliance has no retention date")
	}
	if !toldAbout(t, s, relier.ID, relied.LinkID) {
		t.Fatal("Bank B was not told the holder had withdrawn")
	}

	// What was delivered stays. Bank B holds its own copy under its own key,
	// and a withdrawal does not reach into another institution's custody.
	if n := count(t, s, `SELECT count(*) FROM delivered_claims WHERE transfer_session_id = $1`,
		relied.TransferID); n != deliveredBefore {
		t.Fatalf("%d delivered claim rows after the withdrawal, want %d", n, deliveredBefore)
	}

	// ---- And nothing further reaches Bank B about this person. The issuer
	// changes the customer's details and re-issues; the platform has nowhere
	// to route it, because the reliance is no longer relied upon.
	s.Change(t, issuer, relied.BlockID, "CONTACT_CHANGE", "subject_token",
		testenv.AsPerson("e2e07-changed-"+uuid.NewString()[:8]))
	s.Sign(t, issuer.ID)
	s.Follow(t, issuer.ID)
	must(t, s.Publish(t, issuer.ID))
	s.Propagate(t, issuer.ID, s.Platform)

	notices, err := s.Propagations.List(ctx, relier.ID, false)
	must(t, err)
	if len(notices) != 0 {
		t.Fatalf("%d change notifications reached a relier whose holder withdrew", len(notices))
	}
	// The reliance is not a dependent that was *passed over* — it is not a
	// dependent at all, because withdrawal took it out of the routing table
	// the platform resolves a lineage through. That is stronger than the
	// design's `LINK_NOT_ELIGIBLE`, and it is recorded as a deviation in the
	// Sprint 1.8 plan (§G.1): the platform cannot enumerate a reliance nobody
	// relies on, so it cannot leak one either.
	if n := count(t, s, `SELECT count(*) FROM propagation_dependents WHERE link_id = $1`,
		relied.LinkID); n != 0 {
		t.Fatalf("the withdrawn reliance was considered as a dependent %d time(s); "+
			"de-routing is meant to remove it from the question entirely", n)
	}
	if n := count(t, s, `SELECT count(*) FROM reliance_routes WHERE link_id = $1 AND active`,
		relied.LinkID); n != 0 {
		t.Fatal("the withdrawn reliance is still routed to")
	}
	// What makes the silence accountable is not a propagation row but the
	// link's own history and the notice Bank B was sent, both asserted above:
	// the reliance ended for a stated reason, on the record, in Bank B's tenant.
	var reason string
	must(t, s.Pool.QueryRow(ctx, `SELECT reason_code FROM reliance_link_events
		 WHERE link_id = $1 ORDER BY seq DESC LIMIT 1`, relied.LinkID).Scan(&reason))
	if reason != reliance.ReasonConsentWithdrawn {
		t.Fatalf("the reliance's last recorded change says %q, want %s", reason, reliance.ReasonConsentWithdrawn)
	}
}

func credentialBytes(t *testing.T, s *testenv.Stack, credentialID uuid.UUID) string {
	t.Helper()
	var signed, sig []byte
	if err := s.Pool.QueryRow(context.Background(), `SELECT signed_bytes, signature FROM credentials
		 WHERE credential_id = $1`, credentialID).Scan(&signed, &sig); err != nil {
		t.Fatalf("read the credential: %v", err)
	}
	return string(signed) + "|" + string(sig)
}

func currentDecision(t *testing.T, s *testenv.Stack, tenantID, sessionID uuid.UUID) string {
	t.Helper()
	var outcome, rule string
	if err := s.Pool.QueryRow(context.Background(), `
		SELECT outcome, rule FROM decisions WHERE tenant_id = $1 AND session_id = $2 AND state = 'FINAL'`,
		tenantID, sessionID).Scan(&outcome, &rule); err != nil {
		t.Fatalf("read the decision: %v", err)
	}
	return outcome + "/" + rule
}
