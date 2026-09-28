package reuse_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// issuerActor is Bank A acting on its own credential.
func (l linked) issuerActor() applier.Actor {
	return applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_issuer"}
}

func (l linked) statusRequest(reason string) credential.StatusRequest {
	return credential.StatusRequest{TenantID: l.issuer.ID, CredentialID: l.credentialID, Actor: l.issuerActor(),
		ReasonCode: reason, CommandID: uuid.NewString()}
}

// notices are what this relier has been told, newest first.
func (l linked) notices(t *testing.T) []reliance.Notice {
	t.Helper()
	out, err := l.s.Notices.List(context.Background(), l.relier.ID, false, 50)
	must(t, err)
	return out
}

// route runs the router over this test's own tenants: the issuer's events, and
// the registry's, which live in the platform's.
func (l linked) route(t *testing.T) {
	t.Helper()
	l.s.Route(t, l.issuer.ID, l.s.Platform)
}

func (l linked) linkState(t *testing.T) string {
	t.Helper()
	var state string
	must(t, l.s.Pool.QueryRow(context.Background(), `SELECT state FROM reliance_links WHERE link_id = $1`,
		l.linkID).Scan(&state))
	return state
}

// eventOf is the issuer's own event of a kind, for handing to the router a
// second time.
func (l linked) eventOf(t *testing.T, eventType string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	must(t, l.s.Pool.QueryRow(context.Background(), `
		SELECT event_id FROM domain_events WHERE tenant_id = $1 AND aggregate_id = $2 AND event_type = $3
		 ORDER BY occurred_at DESC LIMIT 1`, l.issuer.ID, l.credentialID, eventType).Scan(&id))
	return id
}

// T-GR-05: what an issuer does to a credential reaches the institutions that
// relied on it — as a coarse notice about their own link, with the platform's
// default action already applied. The issuer is told nothing in return.
func TestAnIssuersRevocationReachesTheRelierAsANotice(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	// The issuer's own reason is ADMINISTRATIVE; what crosses to the relier is
	// the class of thing that happened, not the issuer's word for it.
	must(t, l.s.Statuses.Revoke(ctx, l.statusRequest(credential.ReasonAdministrative)))
	l.route(t)

	notices := l.notices(t)
	if len(notices) != 1 {
		t.Fatalf("%d notices", len(notices))
	}
	n := notices[0]
	if n.Type != reliance.NoticeUpstreamRevoked || n.SubjectID != l.linkID || n.SubjectType != "reliance_link" {
		t.Fatalf("notice %+v", n)
	}
	if n.ReasonClass != reliance.ClassIssuerRevoked {
		t.Fatalf("reason class %s", n.ReasonClass)
	}
	if n.ReasonClass == credential.ReasonAdministrative {
		t.Fatal("the notice carries the issuer's own reason code")
	}
	// The default action: the relier stops relying until it has looked (§8.4).
	if state := l.linkState(t); state != string(reliance.StateSuspended) {
		t.Fatalf("the link is %s", state)
	}
	var reason string
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT reason_code FROM reliance_link_events WHERE link_id = $1 ORDER BY seq DESC LIMIT 1`,
		l.linkID).Scan(&reason))
	if reason != reliance.ReasonUpstreamRevoked {
		t.Fatalf("the link's history says %s", reason)
	}

	// A redelivered message writes nothing new: the same event, handled twice,
	// is one notice — and the one that was already there.
	must(t, l.s.Router.Credential(ctx, outbox.Message{EventID: l.eventOf(t, "CredentialRevoked"),
		TenantID: l.issuer.ID}))
	again := l.notices(t)
	if len(again) != 1 || !again[0].CreatedAt.Equal(n.CreatedAt) {
		t.Fatalf("%d notices after a redelivery (%v, was %v)", len(again), again[0].CreatedAt, n.CreatedAt)
	}

	// And the issuer learns nothing at all: no notice of its own, and nothing
	// in its tenant about anybody's link.
	issuerNotices, err := l.s.Notices.List(ctx, l.issuer.ID, false, 50)
	must(t, err)
	if len(issuerNotices) != 0 {
		t.Fatalf("the issuer was told %d things about its reliers", len(issuerNotices))
	}
	var issuerRows int
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM institution_notices WHERE tenant_id = $1`, l.issuer.ID).Scan(&issuerRows))
	if issuerRows != 0 {
		t.Fatalf("%d notice rows sit in the issuer's tenant", issuerRows)
	}
}

// A suspension and a reinstatement are the issuer changing its mind, and the
// link follows — but only while it was this router that suspended it.
func TestASuspensionAndItsReinstatementCarryToTheLink(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	must(t, l.s.Statuses.Suspend(ctx, l.statusRequest(credential.ReasonInvestigation)))
	l.route(t)
	if state := l.linkState(t); state != string(reliance.StateSuspended) {
		t.Fatalf("after the issuer's suspension the link is %s", state)
	}

	_, err := l.s.Statuses.Reinstate(ctx, l.statusRequest(credential.ReasonInvestigation))
	must(t, err)
	l.route(t)
	if state := l.linkState(t); state != string(reliance.StateActive) {
		t.Fatalf("after the issuer's reinstatement the link is %s", state)
	}
	types := map[string]int{}
	for _, n := range l.notices(t) {
		types[n.Type]++
	}
	if types[reliance.NoticeUpstreamSuspended] != 1 || types[reliance.NoticeUpstreamReinstated] != 1 {
		t.Fatalf("notices %v", types)
	}
}

// A link the relier suspended for its own reasons is not un-suspended because
// the issuer reinstated the credential: the two are different decisions, and
// only the one who made it can unmake it (§8.4).
func TestAReinstatementDoesNotClearTheReliersOwnSuspension(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	must(t, l.s.Links.Apply(ctx, l.s.App, reliance.Move{
		TenantID: l.relier.ID, InstitutionID: l.relier.InstitutionID, LinkID: l.linkID,
		Trigger: reliance.TriggerSuspend, Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"},
		Reason: reliance.ReasonInvestigation, CommandID: uuid.NewString()}))

	must(t, l.s.Statuses.Suspend(ctx, l.statusRequest(credential.ReasonInvestigation)))
	l.route(t)
	_, err := l.s.Statuses.Reinstate(ctx, l.statusRequest(credential.ReasonInvestigation))
	must(t, err)
	l.route(t)

	if state := l.linkState(t); state != string(reliance.StateSuspended) {
		t.Fatalf("the relier's own suspension was cleared: the link is %s", state)
	}
	// It was still told what happened.
	types := map[string]int{}
	for _, n := range l.notices(t) {
		types[n.Type]++
	}
	if types[reliance.NoticeUpstreamReinstated] != 1 {
		t.Fatalf("notices %v", types)
	}

	// The relier clears its own suspension. Now a second upstream suspension —
	// and its reinstatement — is the router's to clear, because the latest
	// suspension is the one it made.
	must(t, l.s.Links.Apply(ctx, l.s.App, reliance.Move{
		TenantID: l.relier.ID, InstitutionID: l.relier.InstitutionID, LinkID: l.linkID,
		Trigger: reliance.TriggerReinstate, Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"},
		Reason: reliance.ReasonInvestigation, CommandID: uuid.NewString()}))
	must(t, l.s.Statuses.Suspend(ctx, l.statusRequest(credential.ReasonHolderRequest)))
	l.route(t)
	if state := l.linkState(t); state != string(reliance.StateSuspended) {
		t.Fatalf("the second upstream suspension left the link %s", state)
	}
	_, err = l.s.Statuses.Reinstate(ctx, l.statusRequest(credential.ReasonInvestigation))
	must(t, err)
	l.route(t)
	if state := l.linkState(t); state != string(reliance.StateActive) {
		t.Fatalf("the router did not clear its own second suspension: the link is %s", state)
	}
}

// A route the platform has switched off reaches nobody: a link that is no
// longer relied on is not told about what it no longer rests on (§8.4).
func TestAnInactiveRouteIsNotNotified(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	_, err := l.s.Pool.Exec(ctx, `UPDATE reliance_routes SET active = false WHERE link_id = $1`, l.linkID)
	must(t, err)

	must(t, l.s.Statuses.Revoke(ctx, l.statusRequest(credential.ReasonAdministrative)))
	l.route(t)

	if notices := l.notices(t); len(notices) != 0 {
		t.Fatalf("an inactive route was told %d things", len(notices))
	}
	if state := l.linkState(t); state != string(reliance.StateActive) {
		t.Fatalf("an inactive route moved its link to %s", state)
	}
}

// A link's history says why it changed, always: a move with no reason is
// refused before it is written.
func TestALinkMoveWithoutAReasonIsRefused(t *testing.T) {
	l := newLinked(t)
	err := l.s.Links.Apply(context.Background(), l.s.App, reliance.Move{
		TenantID: l.relier.ID, InstitutionID: l.relier.InstitutionID, LinkID: l.linkID,
		Trigger: reliance.TriggerSuspend, Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"},
		CommandID: uuid.NewString()})
	if err == nil {
		t.Fatal("a link changed for no stated reason")
	}
	// Refused by the rule, before any write: the database's own CHECK is the
	// second line, not the first.
	if !strings.Contains(err.Error(), "records why") {
		t.Fatalf("the refusal came from somewhere else: %v", err)
	}
	if state := l.linkState(t); state != string(reliance.StateActive) {
		t.Fatalf("the refused move left the link %s", state)
	}
}

// A key declared compromised reaches every relier whose credential it signed
// inside the window, and suspends what rests on it (§8.4).
func TestAKeyCompromiseReachesTheRelierWithItsWindow(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	key, err := trust.LoadKey(ctx, l.s.Pool, l.s.Registry.RegistryID(), l.issuer.CredentialKey.KeyID())
	must(t, err)
	must(t, l.s.Governance.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{KeyID: key.KeyID,
		CompromisedSinceLogSeq: key.RegisteredLogSeq, Principal: "prin_gov", CommandID: uuid.NewString()}))
	l.route(t)

	var found *reliance.Notice
	for _, n := range l.notices(t) {
		if n.Type == reliance.NoticeKeyCompromise {
			notice := n
			found = &notice
		}
	}
	if found == nil {
		t.Fatalf("no compromise notice: %+v", l.notices(t))
	}
	if found.SubjectID != l.linkID || found.ReasonClass != reliance.ClassInSuspectWindow {
		t.Fatalf("notice %+v", *found)
	}
	if state := l.linkState(t); state != string(reliance.StateSuspended) {
		t.Fatalf("the link is %s although its credential's signature is suspect", state)
	}
}

// A notice is acknowledged once, by its recipient, and the acknowledgement is
// recorded in that institution's own chain.
func TestANoticeIsAcknowledgedOnce(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	must(t, l.s.Statuses.Revoke(ctx, l.statusRequest(credential.ReasonIssuerRevoked)))
	l.route(t)
	notice := l.notices(t)[0]

	acked, err := l.s.Notices.Acknowledge(ctx, l.relier.ID, notice.ID, "prin_relier", "req-1")
	must(t, err)
	if acked.AcknowledgedAt == nil {
		t.Fatal("the notice was not acknowledged")
	}
	again, err := l.s.Notices.Acknowledge(ctx, l.relier.ID, notice.ID, "prin_someone_else", "req-2")
	must(t, err)
	if !again.AcknowledgedAt.Equal(*acked.AcknowledgedAt) {
		t.Fatal("a second acknowledgement rewrote the first")
	}
	var records int
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_records WHERE tenant_id = $1 AND audit_type = 'NOTICE_ACKNOWLEDGED' AND target_id = $2`,
		l.relier.ID, notice.ID.String()).Scan(&records))
	if records != 1 {
		t.Fatalf("%d acknowledgement records", records)
	}

	// Another institution's notice does not exist.
	if _, err := l.s.Notices.Acknowledge(ctx, l.issuer.ID, notice.ID, "prin_issuer", "req-3"); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("another institution acknowledged this notice: %v", err)
	}
}
