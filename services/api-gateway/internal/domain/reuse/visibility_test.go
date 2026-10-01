package reuse_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// §8.3's visibility matrix, as far as the domain reads can express it: the
// relier sees its own link and nothing of the issuer's records; the issuer sees
// nothing of the relier's; the holder sees every institution that received
// their credential, because they consented to each one.
func TestWhoCanSeeALink(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	// The relier: its own links, for its own block.
	links, err := l.s.Links.ForBlock(ctx, l.relier.ID, l.block)
	must(t, err)
	if len(links) != 1 || links[0].ID != l.linkID {
		t.Fatalf("the relier sees %d links", len(links))
	}
	if links[0].IssuerInstitutionID != l.issuer.InstitutionID {
		t.Fatalf("the link names issuer %s", links[0].IssuerInstitutionID)
	}

	// The same block, asked for by the issuer: not its block, so no links.
	issuerView, err := l.s.Links.ForBlock(ctx, l.issuer.ID, l.block)
	must(t, err)
	if len(issuerView) != 0 {
		t.Fatalf("the issuer sees %d of the relier's links", len(issuerView))
	}
	// And the link itself, by id, is not found for anyone but its owner.
	if _, err := l.s.Links.Get(ctx, l.issuer.ID, l.linkID); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("the issuer read the relier's link: %v", err)
	}
	other := l.s.RelyingTenant(t)
	if _, err := l.s.Links.Get(ctx, other.ID, l.linkID); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("another relier read this link: %v", err)
	}

	// The link's own record holds nothing of the issuer's side: not its block,
	// not its subject, not the credential.
	detail, err := l.s.Links.Detail(ctx, l.relier.ID, l.linkID)
	must(t, err)
	if len(detail.Basis) != 1 {
		t.Fatalf("%d basis rows", len(detail.Basis))
	}
	var issuerBlockSeen int
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM reliance_links
		 WHERE link_id = $1 AND (relier_block_id = $2 OR issuer_lineage_ref = $3::text::bytea)`,
		l.linkID, l.transfer.BlockID, l.transfer.CredentialID.String()).Scan(&issuerBlockSeen))
	if issuerBlockSeen != 0 {
		t.Fatal("the link holds the issuer's block or credential")
	}

	// The holder: every institution that received this credential, by name,
	// and every permission they gave it — the disclosure, and the standing
	// permission to be updated, which they were offered and can tell apart.
	given, err := l.s.Links.Consents(ctx, l.transfer.LineageID)
	must(t, err)
	byType := map[string]reliance.Given{}
	for _, g := range given {
		byType[g.Type] = g
		if g.RecipientInstitution != l.relier.InstitutionID || g.Recipient == "" {
			t.Fatalf("recipient %+v", g)
		}
	}
	disclosure, ok := byType["TRANSFER_DISCLOSURE"]
	if !ok {
		t.Fatalf("the holder sees no disclosure consent: %+v", given)
	}
	if disclosure.LinkID == nil || *disclosure.LinkID != l.linkID {
		t.Fatalf("the holder's consent does not name the link it produced: %+v", disclosure)
	}
	standing, ok := byType["UPDATE_DELIVERY"]
	if !ok {
		t.Fatalf("the holder was not offered a standing permission: %+v", given)
	}
	// This holder declined it, so it is on the record as declined rather than
	// missing: being asked is itself worth knowing.
	if standing.State != "DENIED" {
		t.Fatalf("the standing permission is %s", standing.State)
	}
}

// T-GR-08: the holder says a link is not theirs. It is suspended, with their
// challenge on the record — and a link of another credential is not theirs to
// challenge.
func TestTheHolderChallengesTheirOwnLink(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	// Another holder's credential, presented to the same relier.
	elsewhere := newLinked(t)

	holderID := "holder:" + uuid.NewString()
	if err := l.s.Links.Challenge(ctx, l.s.App, l.transfer.LineageID, elsewhere.linkID, holderID,
		uuid.NewString()); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("a holder challenged another credential's link: %v", err)
	}
	if state := elsewhere.linkState(t); state != string(reliance.StateActive) {
		t.Fatalf("the other link is %s", state)
	}

	must(t, l.s.Links.Challenge(ctx, l.s.App, l.transfer.LineageID, l.linkID, holderID, uuid.NewString()))
	if state := l.linkState(t); state != string(reliance.StateSuspended) {
		t.Fatalf("the challenged link is %s", state)
	}
	var reason, actor, actorID string
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT reason_code, actor_kind, actor_id FROM reliance_link_events
		 WHERE link_id = $1 ORDER BY seq DESC LIMIT 1`, l.linkID).Scan(&reason, &actor, &actorID))
	if reason != reliance.ReasonChallenged || actor != string(fsm.ActorHolder) {
		t.Fatalf("the history records %s by %s", reason, actor)
	}
	// And by *which* holder: the session that said so, not the platform's word
	// for it.
	if actorID != holderID {
		t.Fatalf("the challenge is recorded as %s, not %s", actorID, holderID)
	}
}

// A relier suspends, reinstates and revokes its own link, and the history says
// who did what and why (§30.11).
func TestARelierManagesItsOwnLink(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	relier := applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"}
	move := func(trigger fsm.Trigger, reason string) error {
		return l.s.Links.Apply(ctx, l.s.App, reliance.Move{TenantID: l.relier.ID,
			InstitutionID: l.relier.InstitutionID, LinkID: l.linkID, Trigger: trigger, Actor: relier,
			Reason: reason, CommandID: uuid.NewString()})
	}

	must(t, move(reliance.TriggerSuspend, reliance.ReasonInvestigation))
	if state := l.linkState(t); state != string(reliance.StateSuspended) {
		t.Fatalf("the link is %s", state)
	}
	must(t, move(reliance.TriggerReinstate, reliance.ReasonInvestigation))
	if state := l.linkState(t); state != string(reliance.StateActive) {
		t.Fatalf("the link is %s", state)
	}
	must(t, move(reliance.TriggerRevoke, reliance.ReasonRelierDecision))
	if state := l.linkState(t); state != string(reliance.StateRevoked) {
		t.Fatalf("the link is %s", state)
	}
	// And a revoked link is not suspended again: it is where it ends.
	if err := move(reliance.TriggerSuspend, reliance.ReasonInvestigation); err == nil {
		t.Fatal("a revoked link was suspended")
	}

	// A revoked link is not routed to any more: the relier is not told about a
	// credential it has stopped relying on.
	var active bool
	must(t, l.s.Pool.QueryRow(ctx, `SELECT active FROM reliance_routes WHERE link_id = $1`, l.linkID).Scan(&active))
	if active {
		t.Error("a revoked link is still routed to")
	}
	var retention *string
	must(t, l.s.Pool.QueryRow(ctx, `SELECT retention_until::text FROM reliance_links WHERE link_id = $1`,
		l.linkID).Scan(&retention))
	if retention == nil {
		t.Error("a revoked link is kept for no stated period")
	}

	detail, err := l.s.Links.Detail(ctx, l.relier.ID, l.linkID)
	must(t, err)
	if len(detail.Events) != 3 {
		t.Fatalf("%d history rows", len(detail.Events))
	}
	for i, want := range []struct{ to, reason string }{
		{string(reliance.StateSuspended), reliance.ReasonInvestigation},
		{string(reliance.StateActive), reliance.ReasonInvestigation},
		{string(reliance.StateRevoked), reliance.ReasonRelierDecision},
	} {
		e := detail.Events[i]
		if string(e.ToState) != want.to || e.Reason != want.reason || e.ActorKind != string(fsm.ActorRelier) {
			t.Errorf("event %d is %+v", i, e)
		}
	}
}
