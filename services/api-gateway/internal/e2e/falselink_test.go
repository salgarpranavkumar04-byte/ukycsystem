//go:build dev

package e2e_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/testenv"
)

// E2E-05 (Flow F): a reliance that turns out to be false.
//
// A link said "this customer of mine is that person the other bank verified",
// and it was wrong — a phished share code, a coerced holder, a fraud the
// issuer found later. Flow F's point is that nothing about unwinding it is
// automatic: a doubt *suspends* a reliance so it stops being acted on, a human
// looks at the basis, and only then is it revoked or cleared. Nothing is ever
// deleted, and Bank A's own records show only Bank A's own actions throughout.
//
// Two of Flow F's three triggers exist and are run here: the holder saying
// "that is not me", and the issuer revoking what the reliance rests on. The
// third — an invalidated piece of evidence opening a review of the links whose
// basis consumed it — is recorded as a gap (R-24), not simulated.
func TestE2E05AFalseRelianceIsSuspendedInvestigatedAndRevoked(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)

	// Two reliances of Bank B's, on two different customers of Bank A's, so
	// each trigger can act on its own without the other explaining the result.
	challenged := s.Linked(t, issuer, relier, "e2e05-challenged-"+uuid.NewString()[:8])
	fraudulent := s.Linked(t, issuer, relier, "e2e05-fraudulent-"+uuid.NewString()[:8])

	// ---- Trigger 1: the holder says it is not them.
	//
	// The holder is bound to the lineage they were verified for, so this is
	// not a lever anyone can pull on anyone's reliance: the same call against
	// the other link is a 404, which is also how the holder is prevented from
	// discovering that the other link exists.
	holderID := "holder:" + uuid.NewString()
	if err := s.Links.Challenge(ctx, s.App, challenged.LineageID, fraudulent.LinkID, holderID,
		uuid.NewString()); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("a holder challenged a link of another lineage: %v", err)
	}
	must(t, s.Links.Challenge(ctx, s.App, challenged.LineageID, challenged.LinkID, holderID, uuid.NewString()))

	if state := linkState(t, s, challenged.LinkID); state != string(reliance.StateSuspended) {
		t.Fatalf("the challenged reliance is %s", state)
	}
	if reason := suspensionReason(t, s, challenged.LinkID); reason != reliance.ReasonChallenged {
		t.Fatalf("the challenged reliance is suspended for %q, want %s", reason, reliance.ReasonChallenged)
	}
	// Bank B is told, because it is the one that must stop relying.
	if !toldAbout(t, s, relier.ID, challenged.LinkID) {
		t.Fatal("Bank B was not told its reliance had been challenged")
	}

	// ---- Trigger 2: Bank A finds the fraud and revokes what it issued.
	//
	// Bank A acts on its own customer, knowing nothing of who relied. The
	// platform's router is what turns that into a suspension in Bank B's
	// tenant.
	must(t, s.Statuses.Revoke(ctx, credential.StatusRequest{
		TenantID: issuer.ID, CredentialID: fraudulent.CredentialID, ReasonCode: credential.ReasonIssuerRevoked,
		Actor:     applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_issuer"},
		CommandID: uuid.NewString()}))
	s.Route(t, issuer.ID, s.Platform)

	if state := linkState(t, s, fraudulent.LinkID); state != string(reliance.StateSuspended) {
		t.Fatalf("the reliance on a revoked credential is %s", state)
	}
	if reason := suspensionReason(t, s, fraudulent.LinkID); reason != reliance.ReasonUpstreamRevoked {
		t.Fatalf("suspended for %q, want %s", reason, reliance.ReasonUpstreamRevoked)
	}
	if !toldAbout(t, s, relier.ID, fraudulent.LinkID) {
		t.Fatal("Bank B was not told the credential it relied on was revoked")
	}

	// ---- The investigation reads the basis. This is what makes a judgement
	// possible rather than a guess: every piece of evidence the reliance ever
	// rested on is still named, and still there.
	var basis struct {
		transferID, reuseSession, decision, consent, authorization uuid.UUID
		authenticity, validity, liveness, match, reuse             uuid.UUID
	}
	must(t, s.Pool.QueryRow(ctx, `
		SELECT transfer_session_id, reuse_session_id, decision_id, consent_id, authorization_id,
		       authenticity_evidence_id, validity_evidence_id, liveness_evidence_id,
		       holder_match_evidence_id, reuse_evidence_id
		  FROM reliance_link_basis WHERE link_id = $1`, fraudulent.LinkID).Scan(
		&basis.transferID, &basis.reuseSession, &basis.decision, &basis.consent, &basis.authorization,
		&basis.authenticity, &basis.validity, &basis.liveness, &basis.match, &basis.reuse))
	for name, id := range map[string]uuid.UUID{
		"transfer": basis.transferID, "reuse session": basis.reuseSession, "decision": basis.decision,
		"consent": basis.consent, "authorization": basis.authorization, "authenticity": basis.authenticity,
		"validity": basis.validity, "liveness": basis.liveness, "holder match": basis.match,
		"reuse evidence": basis.reuse,
	} {
		if id == uuid.Nil {
			t.Fatalf("the basis names no %s, so there is nothing to investigate", name)
		}
	}
	for _, id := range []uuid.UUID{basis.liveness, basis.match, basis.reuse} {
		if n := count(t, s, `SELECT count(*) FROM evidence WHERE evidence_id = $1`, id); n != 1 {
			t.Fatalf("evidence %s the reliance rested on is gone", id)
		}
	}

	// ---- Confirmed false: Bank B revokes its own reliance, with the design's
	// own reason. Revocation is terminal, and the platform stops routing to it.
	must(t, s.Links.Apply(ctx, s.App, reliance.Move{
		TenantID: relier.ID, InstitutionID: relier.InstitutionID, LinkID: fraudulent.LinkID,
		Trigger: reliance.TriggerRevoke, Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"},
		Reason: "FALSE_LINK_CONFIRMED", CommandID: uuid.NewString()}))
	if state := linkState(t, s, fraudulent.LinkID); state != string(reliance.StateRevoked) {
		t.Fatalf("the confirmed false reliance is %s", state)
	}
	if n := count(t, s, `SELECT count(*) FROM reliance_routes WHERE link_id = $1 AND active`,
		fraudulent.LinkID); n != 0 {
		t.Fatal("the platform still routes to a revoked reliance")
	}

	// ---- Cleared: the challenge on the other reliance came to nothing, and
	// because its upstream credential was never revoked it can be reinstated.
	must(t, s.Links.Apply(ctx, s.App, reliance.Move{
		TenantID: relier.ID, InstitutionID: relier.InstitutionID, LinkID: challenged.LinkID,
		Trigger: reliance.TriggerReinstate, Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"},
		Reason: reliance.ReasonChallenged, CommandID: uuid.NewString()}))
	if state := linkState(t, s, challenged.LinkID); state != string(reliance.StateActive) {
		t.Fatalf("the cleared reliance is %s", state)
	}
	if n := count(t, s, `SELECT count(*) FROM reliance_routes WHERE link_id = $1 AND active`,
		challenged.LinkID); n != 1 {
		t.Fatal("a reinstated reliance is not routed to again")
	}

	// ---- Every step is in the record, and none of it is in Bank A's.
	//
	// The link's own history is append-only: a challenge, a suspension, a
	// revocation and a reinstatement are five rows, not one row rewritten
	// four times.
	for _, c := range []struct {
		what string
		link uuid.UUID
		want []string
	}{
		{"the challenged reliance", challenged.LinkID, []string{
			"ACTIVE→SUSPENDED CHALLENGED HOLDER", "SUSPENDED→ACTIVE CHALLENGED RELIER"}},
		{"the false reliance", fraudulent.LinkID, []string{
			"ACTIVE→SUSPENDED UPSTREAM_REVOKED SERVICE", "SUSPENDED→REVOKED FALSE_LINK_CONFIRMED RELIER"}},
	} {
		rows, err := s.Pool.Query(ctx, `
			SELECT from_state || '→' || to_state || ' ' || reason_code || ' ' || actor_kind
			  FROM reliance_link_events WHERE link_id = $1 ORDER BY seq`, c.link)
		must(t, err)
		var got []string
		for rows.Next() {
			var step string
			must(t, rows.Scan(&step))
			got = append(got, step)
		}
		rows.Close()
		if len(got) != len(c.want) {
			t.Fatalf("%s has %d events %v, want %v", c.what, len(got), got, c.want)
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Fatalf("%s step %d is %q, want %q", c.what, i+1, got[i], c.want[i])
			}
		}
	}
	for _, needle := range []string{relier.ID.String(), relier.InstitutionID.String(),
		challenged.LinkID.String(), fraudulent.LinkID.String()} {
		if n := count(t, s, `SELECT count(*) FROM audit_records WHERE tenant_id = $1
			 AND (coalesce(target_id,'') || coalesce(actor_id,'') || coalesce(reason_codes::text,'')) LIKE $2`,
			issuer.ID, "%"+needle+"%"); n != 0 {
			t.Fatalf("Bank A's own audit trail names %s", needle)
		}
	}
	for _, tenant := range []uuid.UUID{issuer.ID, relier.ID, s.Platform} {
		if err := audittest.VerifyTenant(t, s.Pool, tenant); err != nil {
			t.Fatalf("audit chain for %s: %v", tenant, err)
		}
	}
}

func suspensionReason(t *testing.T, s *testenv.Stack, linkID uuid.UUID) string {
	t.Helper()
	reason, err := s.Links.LatestSuspension(context.Background(), linkID)
	must(t, err)
	return reason
}

// toldAbout reports whether an institution has a notice about one of its links.
func toldAbout(t *testing.T, s *testenv.Stack, tenantID, linkID uuid.UUID) bool {
	t.Helper()
	notices, err := s.Notices.List(context.Background(), tenantID, false, 100)
	must(t, err)
	for _, n := range notices {
		if n.SubjectID == linkID {
			return true
		}
	}
	return false
}
