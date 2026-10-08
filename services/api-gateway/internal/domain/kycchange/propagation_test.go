package kycchange_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
	"ukyc/services/api-gateway/internal/testenv"
)

// relied is an issuer whose customer's credential one relier has onboarded on,
// and whose details then change.
type relied struct {
	signing
	relier testenv.Tenant
	link   uuid.UUID
	// delivered is the presentation the reliance rests on, holder included.
	delivered testenv.Relied
}

func newRelied(t *testing.T) relied {
	t.Helper()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "propagated-" + uuid.NewString()[:8]
	r := s.Linked(t, issuer, relier, person)
	w := signing{s: s, issuer: issuer, person: person, block: r.BlockID, credential: r.CredentialID,
		lineage: r.LineageID}
	return relied{signing: w, relier: relier, link: r.LinkID, delivered: r}
}

// dependents is what the platform decided about each dependent of a
// propagation, by link.
func (r relied) dependents(t *testing.T, propagation uuid.UUID) map[uuid.UUID]string {
	t.Helper()
	rows, err := r.s.Pool.Query(context.Background(), `
		SELECT link_id, eligible, coalesce(reason_code, '') FROM propagation_dependents
		 WHERE propagation_id = $1`, propagation)
	must(t, err)
	defer rows.Close()
	out := map[uuid.UUID]string{}
	for rows.Next() {
		var (
			link     uuid.UUID
			eligible bool
			reason   string
		)
		must(t, rows.Scan(&link, &eligible, &reason))
		if eligible {
			out[link] = "ELIGIBLE"
			continue
		}
		out[link] = reason
	}
	must(t, rows.Err())
	return out
}

// T-KC-04: the eligible dependent is notified, and the notice says only what
// this relier was told before — names, in its own scope, and no value.
func TestAChangeReachesTheInstitutionThatReliedOnIt(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)

	ch := r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	propagation, state, class := r.propagationOf(t, kycchange.ClassReissued)
	if class != kycchange.ClassReissued || state != string(kycchange.PropagationTracking) {
		t.Fatalf("the propagation is %s, class %s", state, class)
	}
	if decided := r.dependents(t, propagation); decided[r.link] != "ELIGIBLE" {
		t.Fatalf("the relier that onboarded on the credential was %q", decided[r.link])
	}

	var (
		notification                    uuid.UUID
		notificationState, predecessor  string
		inScope                         []string
		from, to                        *int
		retrievable                     bool
		relierTenant, relierInstitution uuid.UUID
	)
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT notification_id, state, predecessor_status, changed_claims_in_scope, from_lineage_seq,
		       to_lineage_seq, successor_retrievable, relier_tenant_id, relier_institution_id
		  FROM change_notifications WHERE propagation_id = $1`, propagation).
		Scan(&notification, &notificationState, &predecessor, &inScope, &from, &to, &retrievable,
			&relierTenant, &relierInstitution))
	if notificationState != string(kycchange.NotificationDispatched) || relierTenant != r.relier.ID ||
		relierInstitution != r.relier.InstitutionID {
		t.Fatalf("the notification is %s, for %s", notificationState, relierTenant)
	}
	if from == nil || to == nil || *from != 1 || *to != 2 || !retrievable {
		t.Errorf("the notice runs from %v to %v, retrievable=%v", from, to, retrievable)
	}
	if predecessor != "REVOKED" {
		t.Errorf("the predecessor's standing is %q", predecessor)
	}
	// Names only, and only what this relier was disclosed.
	if len(inScope) == 0 {
		t.Fatal("the notice names no changed claim at all")
	}
	for _, claim := range inScope {
		if !strings.Contains(strings.Join(ch.ChangedClaims, ","), claim) {
			t.Errorf("the notice names %s, which did not change", claim)
		}
	}
	var disclosed []string
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT disclosed_claims FROM reliance_link_basis WHERE link_id = $1`, r.link).Scan(&disclosed))
	for _, claim := range inScope {
		found := false
		for _, d := range disclosed {
			found = found || d == claim
		}
		if !found {
			t.Errorf("the notice names %s, which this relier was never disclosed", claim)
		}
	}
}

// T-KC-14: the issuer can see nothing of it. No propagation, dependent,
// notification, event or audit record in the issuer's own tenant names or
// counts an institution that relied on its credential.
func TestTheIssuerSeesNothingOfThePropagation(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	ch := r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	for name, query := range map[string]string{
		"a propagation":  `SELECT count(*) FROM change_propagations WHERE tenant_id = $1`,
		"a dependent":    `SELECT count(*) FROM propagation_dependents WHERE relier_tenant_id = $1`,
		"a notification": `SELECT count(*) FROM change_notifications WHERE tenant_id = $1 OR relier_tenant_id = $1`,
		"a route":        `SELECT count(*) FROM reliance_routes rt JOIN reliance_links l ON l.link_id = rt.link_id WHERE l.tenant_id = $1`,
	} {
		var n int
		must(t, r.s.Pool.QueryRow(ctx, query, r.issuer.ID).Scan(&n))
		if n != 0 {
			t.Errorf("the issuer's tenant holds %d of %s", n, name)
		}
	}
	// Nor does anything in the issuer's own event stream or audit chain name
	// the relier, its institution, its block or its link.
	for _, needle := range []string{r.relier.ID.String(), r.relier.InstitutionID.String(), r.link.String()} {
		var n int
		must(t, r.s.Pool.QueryRow(ctx, `
			SELECT count(*) FROM domain_events WHERE tenant_id = $1 AND payload::text LIKE '%' || $2 || '%'`,
			r.issuer.ID, needle).Scan(&n))
		if n != 0 {
			t.Errorf("%d of the issuer's events name %s", n, needle)
		}
		must(t, r.s.Pool.QueryRow(ctx, `
			SELECT count(*) FROM audit_records WHERE tenant_id = $1 AND (target_id = $2 OR actor_id = $2)`,
			r.issuer.ID, needle).Scan(&n))
		if n != 0 {
			t.Errorf("%d of the issuer's audit records name %s", n, needle)
		}
	}
	// And the change itself, which the issuer may read, carries no count of
	// anything: it ends at the hand-off.
	if ch.State != kycchange.StateNewCredentialIssued {
		t.Fatalf("the change ended at %s", ch.State)
	}
}

// §G.1, condition by condition: every dependent the platform considered is on
// the record, and each one it passed over says why.
func TestEveryDependentConsideredIsRecordedWithItsReason(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		set    func(t *testing.T, r relied)
		reason string
	}{
		{"a link the relier has suspended", func(t *testing.T, r relied) {
			must(t, r.s.Links.Apply(ctx, r.s.App, reliance.Move{TenantID: r.relier.ID,
				InstitutionID: r.relier.InstitutionID, LinkID: r.link, Trigger: reliance.TriggerSuspend,
				Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"}, Reason: "RELIER_INVESTIGATING",
				CommandID: uuid.NewString()}))
		}, kycchange.ReasonLinkNotEligible},
		{"a relier that may no longer rely", func(t *testing.T, r relied) {
			_, err := r.s.Pool.Exec(ctx, `UPDATE institutions SET can_rely = false WHERE institution_id = $1`,
				r.relier.InstitutionID)
			must(t, err)
		}, kycchange.ReasonRelierNotActive},
		{"a relier that has not subscribed to re-issuances", func(t *testing.T, r relied) {
			r.s.Relying(t, r.relier, "policy-v2.0.0", noReissuanceNotices)
		}, kycchange.ReasonNotSubscribed},
		{"a holder who withdrew the consent it rested on", func(t *testing.T, r relied) {
			must(t, r.s.Deliveries.WithdrawConsent(ctx, r.delivered.Holder.Holder, uuid.NewString()))
			// Withdrawal also de-routes the link, through the notice router's
			// own cascade (§24's). That cascade is a separate consumer, so
			// there is a window in which the consent is withdrawn and the link
			// is still routed — and this condition is what closes it. The test
			// takes the router's message itself to stay inside that window;
			// what happens once the cascade has run is
			// TestALinkThatEndedIsNotADependentAtAll.
			_, err := r.s.Pool.Exec(ctx, `
				UPDATE outbox SET published_at = now()
				 WHERE published_at IS NULL AND topic = 'consent'
				   AND event_id IN (SELECT event_id FROM domain_events
				                     WHERE event_type = 'ConsentWithdrawn' AND occurred_at >= $1)`,
				r.s.StartedAt())
			must(t, err)
		}, kycchange.ReasonConsentNotCurrent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelied(t)
			tc.set(t, r)

			r.inScopeChange(t)
			r.s.Propagate(t, r.issuer.ID, r.s.Platform)

			propagation, state, _ := r.propagationOf(t, kycchange.ClassReissued)
			if decided := r.dependents(t, propagation); decided[r.link] != tc.reason {
				t.Fatalf("the dependent was recorded as %q, want %s", decided[r.link], tc.reason)
			}
			// Nothing was told, so the propagation is complete rather than
			// failed — and no notification exists.
			if state != string(kycchange.PropagationCompleted) {
				t.Errorf("the propagation is %s", state)
			}
			var notices int
			must(t, r.s.Pool.QueryRow(ctx, `SELECT count(*) FROM change_notifications WHERE propagation_id = $1`,
				propagation).Scan(&notices))
			if notices != 0 {
				t.Errorf("%d notifications were created for a dependent that was passed over", notices)
			}
		})
	}
}

// A changed claim this relier was never shown is not its business: it is told
// nothing, and the record says exactly that.
func TestARelierIsNotToldAboutClaimsItWasNeverShown(t *testing.T) {
	r := newRelied(t)
	// This relier was disclosed the subject and nothing else; the customer's
	// identity document is what changed.
	r.change(t, "DOCUMENT_CHANGE", "primary_ovd", testenv.OfType("PAN"))
	r.s.Sign(t, r.issuer.ID)
	r.s.Follow(t, r.issuer.ID)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	propagation, state, _ := r.propagationOf(t, kycchange.ClassReissued)
	if decided := r.dependents(t, propagation); decided[r.link] != kycchange.ReasonNoChangeInScope {
		t.Fatalf("the dependent was recorded as %q", decided[r.link])
	}
	if state != string(kycchange.PropagationCompleted) {
		t.Errorf("the propagation is %s", state)
	}
}

// A status change is every dependent's business, whatever it was shown and
// whether or not it subscribed: what it relied on is no longer valid.
func TestARevocationReachesEveryDependent(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	// A relier that has opted out of re-issuance notices, and was shown
	// nothing that could change: a revocation reaches it anyway.
	r.s.Relying(t, r.relier, "policy-v2.0.0", noReissuanceNotices)

	must(t, r.s.Statuses.Revoke(ctx, credential.StatusRequest{TenantID: r.issuer.ID,
		CredentialID: r.credential, Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_issuer"},
		ReasonCode: credential.ReasonIssuerRevoked, CommandID: uuid.NewString()}))
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	propagation, state, class := r.propagationOf(t, kycchange.ClassRevocation)
	if class != kycchange.ClassRevocation {
		t.Fatalf("the propagation is class %s", class)
	}
	if decided := r.dependents(t, propagation); decided[r.link] != "ELIGIBLE" {
		t.Fatalf("a revocation was withheld from a dependent: %q", decided[r.link])
	}
	if state != string(kycchange.PropagationTracking) {
		t.Errorf("the propagation is %s", state)
	}
	var notices int
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM change_notifications WHERE propagation_id = $1 AND class = 'REVOCATION'`,
		propagation).Scan(&notices))
	if notices != 1 {
		t.Errorf("%d revocation notices", notices)
	}
}

// T-KC-09: two changes before the relier has acted. The older notification is
// superseded, so the relier is asked for the newer credential only — it moves
// straight to the latest rather than applying each change in turn.
func TestANewerChangeSupersedesAnUnansweredOne(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)

	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)
	first, _, _ := r.propagationOf(t, kycchange.ClassReissued)

	// The customer's details change again before the relier has answered.
	r.credential = r.successorOf(t)
	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)
	second, _, _ := r.propagationOf(t, kycchange.ClassReissued)
	if second == first {
		t.Fatal("the second change started no propagation of its own")
	}

	var firstState, secondState string
	must(t, r.s.Pool.QueryRow(ctx, `SELECT state FROM change_notifications WHERE propagation_id = $1`,
		first).Scan(&firstState))
	must(t, r.s.Pool.QueryRow(ctx, `SELECT state FROM change_notifications WHERE propagation_id = $1`,
		second).Scan(&secondState))
	if firstState != string(kycchange.NotificationSuperseded) {
		t.Errorf("the older notification is %s", firstState)
	}
	if secondState != string(kycchange.NotificationDispatched) {
		t.Errorf("the newer notification is %s", secondState)
	}
	// Both re-issuances are on the lineage's record, in order, and so is every
	// propagation the lineage has had: the sequence orders them all.
	var seqs []int
	rows, err := r.s.Pool.Query(ctx, `
		SELECT propagation_seq FROM change_propagations WHERE lineage_id = $1 ORDER BY propagation_seq`,
		r.lineage)
	must(t, err)
	for rows.Next() {
		var n int
		must(t, rows.Scan(&n))
		seqs = append(seqs, n)
	}
	rows.Close()
	for i, n := range seqs {
		if n != i+1 {
			t.Fatalf("the lineage's propagations are numbered %v", seqs)
		}
	}
	var firstSeq, secondSeq int
	must(t, r.s.Pool.QueryRow(ctx, `SELECT propagation_seq FROM change_propagations WHERE propagation_id = $1`,
		first).Scan(&firstSeq))
	must(t, r.s.Pool.QueryRow(ctx, `SELECT propagation_seq FROM change_propagations WHERE propagation_id = $1`,
		second).Scan(&secondSeq))
	if secondSeq <= firstSeq {
		t.Errorf("the second change is propagation %d, after %d", secondSeq, firstSeq)
	}
}

// T-KC-08's first half: the same news delivered twice starts one propagation
// and notifies one dependent once.
func TestTheSameNewsStartsOnePropagation(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	// Every message of the issuer's, delivered again.
	_, err := r.s.Pool.Exec(ctx, `UPDATE outbox SET published_at = NULL, attempts = 0 WHERE tenant_id = $1`,
		r.issuer.ID)
	must(t, err)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	var propagations, notices int
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM change_propagations WHERE lineage_id = $1 AND class = 'REISSUED'`,
		r.lineage).Scan(&propagations))
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM change_notifications n JOIN change_propagations g ON g.propagation_id = n.propagation_id
		 WHERE g.lineage_id = $1 AND g.class = 'REISSUED'`, r.lineage).Scan(&notices))
	if propagations != 1 || notices != 1 {
		t.Fatalf("%d propagations and %d notices after a redelivery", propagations, notices)
	}
}

// inScopeChange is a change that touches a claim this relier was actually
// disclosed — the customer is re-verified as a different subject — carried
// through to the successor and the hand-off.
func (r relied) inScopeChange(t *testing.T) kycchange.Change {
	t.Helper()
	ch := r.change(t, "CONTACT_CHANGE", "subject_token",
		testenv.AsPerson("renamed-"+uuid.NewString()[:8]))
	r.s.Sign(t, r.issuer.ID)
	r.s.Follow(t, r.issuer.ID)
	ch, err := r.s.Changes.Read(context.Background(), r.issuer.ID, ch.ChangeID)
	must(t, err)
	return ch
}

// propagationOf is the lineage's latest propagation of a class.
func (r relied) propagationOf(t *testing.T, class string) (uuid.UUID, string, string) {
	t.Helper()
	var (
		id    uuid.UUID
		state string
	)
	must(t, r.s.Pool.QueryRow(context.Background(), `
		SELECT propagation_id, state FROM change_propagations WHERE lineage_id = $1 AND class = $2
		 ORDER BY propagation_seq DESC LIMIT 1`, r.lineage, class).Scan(&id, &state))
	return id, state, class
}

// successorOf is the credential that now heads the lineage.
func (r relied) successorOf(t *testing.T) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	must(t, r.s.Pool.QueryRow(context.Background(), `
		SELECT credential_id FROM credentials WHERE lineage_id = $1 ORDER BY lineage_seq DESC LIMIT 1`,
		r.lineage).Scan(&id))
	return id
}

// noReissuanceNotices is a relier that accepts credentials but has not asked to
// hear about re-issuances.
const noReissuanceNotices = `relying:
  accepted_issuers:
    ACCOUNT_OPENING: ["*"]
    LOAN_ORIGINATION: ["*"]
    INSURANCE_ONBOARDING: ["*"]
    LINK_EXISTING_RELATIONSHIP: ["*"]
  allowed_provider_classes: [STAND_IN, UNVALIDATED_MODEL, VALIDATED]
  accept_reliance_basis: false
  max_status_age_minutes: 15
  change_classes: []
`

// A link the relier has ended is de-routed when it ends (§8.4's cascade), so
// the platform no longer resolves the lineage to it at all: it is not a
// dependent that was passed over, it is not a dependent. The design's §G.1
// records such a link as LINK_NOT_ELIGIBLE; this records nothing, because the
// mapping that would have found it is gone — which is the stronger privacy
// property and the one Sprint 1.7 built.
func TestALinkThatEndedIsNotADependentAtAll(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	must(t, r.s.Links.Apply(ctx, r.s.App, reliance.Move{TenantID: r.relier.ID,
		InstitutionID: r.relier.InstitutionID, LinkID: r.link, Trigger: reliance.TriggerRevoke,
		Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"}, Reason: "RELIER_ENDED",
		CommandID: uuid.NewString()}))

	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	propagation, state, _ := r.propagationOf(t, kycchange.ClassReissued)
	if decided := r.dependents(t, propagation); len(decided) != 0 {
		t.Fatalf("an ended link was still considered: %v", decided)
	}
	if state != string(kycchange.PropagationCompleted) {
		t.Errorf("the propagation is %s", state)
	}
	var notices int
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM change_notifications WHERE link_id = $1`, r.link).Scan(&notices))
	if notices != 0 {
		t.Errorf("%d notices for a link that had ended", notices)
	}
}

// What a relier said is the record. A newer change supersedes a notification
// the relier has not answered, and leaves an answered one exactly as it is:
// its outcome was a statement about the relier's own customer, and a later
// change does not retract it.
func TestAnAnsweredNotificationIsNotSuperseded(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)
	first, _, _ := r.propagationOf(t, kycchange.ClassReissued)

	// The relier answers it. (The inbox itself is the next batch; this is the
	// record it will write.)
	_, err := r.s.Pool.Exec(ctx, `
		UPDATE change_notifications
		   SET state = 'ACKNOWLEDGED', outcome = 'APPLIED', acknowledged_at = now(),
		       acknowledged_by = 'prin_relier', version = version + 1
		 WHERE propagation_id = $1`, first)
	must(t, err)

	// And the customer changes again.
	r.credential = r.successorOf(t)
	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	var state, outcome string
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT state, coalesce(outcome, '') FROM change_notifications WHERE propagation_id = $1`,
		first).Scan(&state, &outcome))
	if state != string(kycchange.NotificationAcknowledged) || outcome != kycchange.OutcomeApplied {
		t.Fatalf("the answered notification is %s (%s)", state, outcome)
	}
}

// §G.1's first row, second half: a link the relier has suspended is still told
// that what it relied on has been revoked. It is not relying right now, and it
// may need to act on that anyway — a reinstatement it never heard about would
// leave it relying on a revoked credential.
func TestASuspendedLinkIsStillToldAboutARevocation(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	must(t, r.s.Links.Apply(ctx, r.s.App, reliance.Move{TenantID: r.relier.ID,
		InstitutionID: r.relier.InstitutionID, LinkID: r.link, Trigger: reliance.TriggerSuspend,
		Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"}, Reason: "RELIER_INVESTIGATING",
		CommandID: uuid.NewString()}))

	must(t, r.s.Statuses.Revoke(ctx, credential.StatusRequest{TenantID: r.issuer.ID,
		CredentialID: r.credential, Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_issuer"},
		ReasonCode: credential.ReasonIssuerRevoked, CommandID: uuid.NewString()}))
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	propagation, state, _ := r.propagationOf(t, kycchange.ClassRevocation)
	if decided := r.dependents(t, propagation); decided[r.link] != "ELIGIBLE" {
		t.Fatalf("a suspended link was not told about a revocation: %q", decided[r.link])
	}
	if state != string(kycchange.PropagationTracking) {
		t.Errorf("the propagation is %s", state)
	}
}

// A propagation whose dependents could not be resolved is taken on by the next
// delivery of the same news. The record is committed before the analysis runs,
// so a resolution that fails must not leave a propagation nothing will ever
// finish — and the redelivery must not notify anyone twice.
func TestAnUnfinishedPropagationIsResumed(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	// The change and its hand-off, with no propagation run yet: the change
	// consumer alone, so this test can be the first to propagate it.
	r.change(t, "CONTACT_CHANGE", "subject_token", testenv.AsPerson("renamed-"+uuid.NewString()[:8]))
	r.s.Sign(t, r.issuer.ID)
	r.s.FollowOnly(t, r.issuer.ID)
	var handoff uuid.UUID
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT event_id FROM domain_events
		 WHERE tenant_id = $1 AND event_type = 'KYCIdentityChanged' ORDER BY occurred_at DESC LIMIT 1`,
		r.issuer.ID).Scan(&handoff))

	// A propagation whose view of the graph fails the first time it looks.
	graph := &flakyGraph{real: r.s.Links}
	propagations, err := kycchange.NewPropagations(r.s.App, r.s.Pool, graph, r.s.Policies, r.s.Platform,
		"svc_router")
	must(t, err)

	if err := propagations.Change(ctx, outbox.Message{EventID: handoff}); err == nil {
		t.Fatal("a resolution that failed reported no error")
	}
	propagation, state, _ := r.propagationOf(t, kycchange.ClassReissued)
	if state != string(kycchange.PropagationAnalysing) {
		t.Fatalf("the propagation is %s after its resolution failed", state)
	}

	// The same news again, with the graph readable.
	must(t, propagations.Change(ctx, outbox.Message{EventID: handoff}))
	_, state, _ = r.propagationOf(t, kycchange.ClassReissued)
	if state != string(kycchange.PropagationTracking) {
		t.Fatalf("the resumed propagation is %s", state)
	}
	// One propagation, one dependent considered once, one notice.
	var propagationCount, dependents, notices int
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM change_propagations WHERE lineage_id = $1 AND class = 'REISSUED'`,
		r.lineage).Scan(&propagationCount))
	must(t, r.s.Pool.QueryRow(ctx, `SELECT count(*) FROM propagation_dependents WHERE propagation_id = $1`,
		propagation).Scan(&dependents))
	must(t, r.s.Pool.QueryRow(ctx, `SELECT count(*) FROM change_notifications WHERE propagation_id = $1`,
		propagation).Scan(&notices))
	if propagationCount != 1 || dependents != 1 || notices != 1 {
		t.Fatalf("%d propagations, %d dependents, %d notices", propagationCount, dependents, notices)
	}
}

// flakyGraph is the reliance graph, unreadable once.
type flakyGraph struct {
	real   *reliance.Links
	looked bool
}

func (g *flakyGraph) Dependents(ctx context.Context, issuer, lineage uuid.UUID) ([]reliance.Dependent, error) {
	if !g.looked {
		g.looked = true
		return nil, errors.New("the router mapping could not be read")
	}
	return g.real.Dependents(ctx, issuer, lineage)
}
