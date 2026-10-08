package kycchange_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/testenv"
)

// newToldWithStanding is a relier that was told about a change, whose customer
// allowed updates to be sent when they presented the credential.
func newToldWithStanding(t *testing.T) told {
	t.Helper()
	s := testenv.New(t).AllowingUpdates()
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "updated-" + uuid.NewString()[:8]
	r := s.Linked(t, issuer, relier, person)
	w := relied{
		signing: signing{s: s, issuer: issuer, person: person, block: r.BlockID, credential: r.CredentialID,
			lineage: r.LineageID},
		relier: relier, link: r.LinkID, delivered: r,
	}
	w.inScopeChange(t)
	w.s.Propagate(t, w.issuer.ID, w.s.Platform)
	// The successor's status list published and the registry checkpointed, so
	// the platform's own re-check can say whether it still stands.
	must(t, w.s.Publish(t, issuer.ID))
	notices, err := w.s.Propagations.List(context.Background(), w.relier.ID, true)
	must(t, err)
	if len(notices) != 1 {
		t.Fatalf("the relier's inbox holds %d notices", len(notices))
	}
	return told{relied: w, notice: notices[0]}
}

// T-KC-06's second half: with the holder's standing permission the relier is
// given the successor — the issuer's own signed credential and receipt, and the
// claims for exactly the scope the holder allowed.
func TestTheSuccessorIsDeliveredUnderTheStandingPermission(t *testing.T) {
	ctx := context.Background()
	w := newToldWithStanding(t)

	delivery, err := w.s.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
		TenantID: w.relier.ID, InstitutionID: w.relier.InstitutionID,
		NotificationID: w.notice.NotificationID, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)

	if len(delivery.Credential.Signed) == 0 || delivery.Credential.Sig == "" {
		t.Fatal("the successor was delivered without the issuer's signature")
	}
	if len(delivery.Receipt.Signed) == 0 {
		t.Error("the successor was delivered without its issuance receipt")
	}
	if len(delivery.Claims) == 0 {
		t.Fatal("the successor was delivered with no claims")
	}
	for _, claim := range delivery.Claims {
		if claim.Salt == "" {
			t.Errorf("claim %s came without the salt that opens its commitment", claim.Name)
		}
		if !strings.Contains(strings.Join(w.notice.ChangedClaimsInScope, ","), claim.Name) &&
			claim.Name != "subject_token" {
			t.Errorf("claim %s was delivered though the notice did not name it", claim.Name)
		}
	}
	// It is the successor of what this relier held: one place later in the
	// same lineage, naming the credential it relied on.
	var seq int
	var supersedes uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT lineage_seq, supersedes FROM credentials WHERE lineage_id = $1 ORDER BY lineage_seq DESC LIMIT 1`,
		w.lineage).Scan(&seq, &supersedes))
	if seq != 2 || supersedes != w.credential {
		t.Errorf("the lineage's head is at %d, superseding %s", seq, supersedes)
	}
	// And the delivery is on the record, in the relier's own custody.
	var claims []string
	var consentID uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT claims, consent_id FROM change_deliveries WHERE notification_id = $1`,
		w.notice.NotificationID).Scan(&claims, &consentID))
	if len(claims) == 0 || consentID == uuid.Nil {
		t.Errorf("the delivery records %v under %s", claims, consentID)
	}

	// Asking again returns what was given, without opening the issuer's
	// disclosures a second time.
	again, err := w.s.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
		TenantID: w.relier.ID, InstitutionID: w.relier.InstitutionID,
		NotificationID: w.notice.NotificationID, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	if again.DeliveryID != delivery.DeliveryID || len(again.Claims) != len(delivery.Claims) {
		t.Fatalf("a second retrieval made a different delivery: %s then %s", delivery.DeliveryID, again.DeliveryID)
	}
}

// T-KC-06's first half: without the standing permission, nothing is delivered
// and the relier is told to ask its customer.
func TestWithoutTheStandingPermissionNothingIsDelivered(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)
	_, err := w.s.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
		TenantID: w.relier.ID, InstitutionID: w.relier.InstitutionID,
		NotificationID: w.notice.NotificationID, Principal: "prin_relier", CommandID: uuid.NewString()})
	if err == nil || !strings.Contains(err.Error(), "UPDATE_CONSENT_REQUIRED") {
		t.Fatalf("the retrieval answered %v", err)
	}
	var deliveries int
	must(t, w.s.Pool.QueryRow(ctx, `SELECT count(*) FROM change_deliveries WHERE notification_id = $1`,
		w.notice.NotificationID).Scan(&deliveries))
	if deliveries != 0 {
		t.Errorf("%d deliveries were made without the holder's permission", deliveries)
	}
}

// Every release re-check still applies. A standing permission is not a standing
// exemption: the reliance must still be live, the permission must still stand,
// and the credential must still be one that can be relied on.
func TestEveryReleaseCheckStillApplies(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		set    func(t *testing.T, w told)
		reason string
	}{
		{"the holder withdrew the permission", func(t *testing.T, w told) {
			must(t, w.s.Deliveries.WithdrawConsent(ctx, w.delivered.Holder.Holder, uuid.NewString()))
		}, "CONSENT_WITHDRAWN"},
		{"the permission has expired", func(t *testing.T, w told) {
			_, err := w.s.Pool.Exec(ctx, `
				UPDATE consents SET state = 'EXPIRED', expired_at = now(), version = version + 1
				 WHERE transfer_session_id = $1 AND consent_type = 'UPDATE_DELIVERY'`,
				w.delivered.TransferID)
			must(t, err)
		}, "UPDATE_CONSENT_EXPIRED"},
		{"the relier suspended the reliance itself", func(t *testing.T, w told) {
			// The platform's own upstream suspension is cleared first, so what
			// stops the collection is the relier's own decision and nothing
			// else.
			must(t, w.s.Links.Apply(ctx, w.s.App, reliance.Move{TenantID: w.relier.ID,
				InstitutionID: w.relier.InstitutionID, LinkID: w.link, Trigger: reliance.TriggerReinstate,
				Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"}, Reason: "RELIER_SATISFIED",
				CommandID: uuid.NewString()}))
			must(t, w.s.Links.Apply(ctx, w.s.App, reliance.Move{TenantID: w.relier.ID,
				InstitutionID: w.relier.InstitutionID, LinkID: w.link, Trigger: reliance.TriggerSuspend,
				Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"}, Reason: "RELIER_INVESTIGATING",
				CommandID: uuid.NewString()}))
		}, "LINK_NOT_ACTIVE"},
		{"the relier ended the reliance", func(t *testing.T, w told) {
			must(t, w.s.Links.Apply(ctx, w.s.App, reliance.Move{TenantID: w.relier.ID,
				InstitutionID: w.relier.InstitutionID, LinkID: w.link, Trigger: reliance.TriggerRevoke,
				Actor: applier.Actor{Kind: fsm.ActorRelier, ID: "prin_relier"}, Reason: "RELIER_ENDED",
				CommandID: uuid.NewString()}))
		}, "LINK_NOT_ACTIVE"},
		{"the successor was revoked before it was collected", func(t *testing.T, w told) {
			var successor uuid.UUID
			must(t, w.s.Pool.QueryRow(ctx, `
				SELECT credential_id FROM credentials WHERE lineage_id = $1 AND lineage_seq = 2`,
				w.lineage).Scan(&successor))
			must(t, w.s.Statuses.Revoke(ctx, credential.StatusRequest{TenantID: w.issuer.ID,
				CredentialID: successor, Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_issuer"},
				ReasonCode: credential.ReasonIssuerRevoked, CommandID: uuid.NewString()}))
			must(t, w.s.Publish(t, w.issuer.ID))
		}, "REVOKED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newToldWithStanding(t)
			tc.set(t, w)
			_, err := w.s.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
				TenantID: w.relier.ID, InstitutionID: w.relier.InstitutionID,
				NotificationID: w.notice.NotificationID, Principal: "prin_relier", CommandID: uuid.NewString()})
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("the retrieval answered %v, want %s", err, tc.reason)
			}
			var deliveries int
			must(t, w.s.Pool.QueryRow(ctx, `
				SELECT count(*) FROM change_deliveries WHERE notification_id = $1`,
				w.notice.NotificationID).Scan(&deliveries))
			if deliveries != 0 {
				t.Errorf("%d deliveries were made anyway", deliveries)
			}
		})
	}
}

// T-KC-13: a revocation offers nothing to retrieve. It is news that what the
// relier holds is no longer valid, not an offer of something better — and the
// relier may not opt out of hearing it.
func TestARevocationOffersNothingToRetrieve(t *testing.T) {
	ctx := context.Background()
	// A revocation of its own, with no re-issuance behind it: the issuer has
	// withdrawn the credential, and there is no successor coming.
	s := testenv.New(t).AllowingUpdates()
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	r := s.Linked(t, issuer, relier, "revoked-"+uuid.NewString()[:8])

	must(t, s.Statuses.Revoke(ctx, credential.StatusRequest{TenantID: issuer.ID,
		CredentialID: r.CredentialID, Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_issuer"},
		ReasonCode: credential.ReasonIssuerRevoked, CommandID: uuid.NewString()}))
	s.Propagate(t, issuer.ID, s.Platform)

	notices, err := s.Propagations.List(ctx, relier.ID, true)
	must(t, err)
	if len(notices) != 1 || notices[0].Class != kycchange.ClassRevocation {
		t.Fatalf("the relier's inbox holds %+v", notices)
	}
	if notices[0].SuccessorRetrievable {
		t.Error("a revocation offered a successor")
	}
	_, err = s.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
		TenantID: relier.ID, InstitutionID: relier.InstitutionID,
		NotificationID: notices[0].NotificationID, Principal: "prin_relier", CommandID: uuid.NewString()})
	if err == nil || !strings.Contains(err.Error(), kycchange.ReasonNothingToRetrieve) {
		t.Fatalf("retrieving a revocation answered %v", err)
	}
	// And the relier's answer to it is to stop relying, which is an outcome of
	// its own rather than an application of anything.
	answered, err := s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: relier.ID, NotificationID: notices[0].NotificationID,
		Outcome: kycchange.OutcomeStoppedReliance, LineageSeq: 1, Principal: "prin_relier",
		CommandID: uuid.NewString()})
	must(t, err)
	if answered.Outcome != kycchange.OutcomeStoppedReliance {
		t.Fatalf("the answer is %s", answered.Outcome)
	}
}

// T-KC-11: a relier that never answers. The window closes on its own, the
// notice expires, it is listed as stale — and a late acknowledgement is still
// accepted, because EXPIRED is not the end of the record.
func TestTheWindowClosesAndALateAnswerIsStillAccepted(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)

	// Nothing answered, and the window runs out.
	_, err := w.s.Pool.Exec(ctx, `
		UPDATE change_notifications SET ack_due_at = now() - interval '1 minute'
		 WHERE notification_id = $1`, w.notice.NotificationID)
	must(t, err)
	closed, err := w.s.Propagations.CloseWindows(ctx, []uuid.UUID{w.relier.ID}, 10)
	must(t, err)
	if closed != 1 {
		t.Fatalf("%d windows closed", closed)
	}
	after, err := w.s.Propagations.List(ctx, w.relier.ID, true)
	must(t, err)
	if len(after) != 1 || after[0].State != kycchange.NotificationExpired {
		t.Fatalf("the notice is %v", after)
	}
	_, state, _ := w.propagationOf(t, kycchange.ClassReissued)
	if state != string(kycchange.PropagationTimedOut) {
		t.Fatalf("the propagation is %s", state)
	}

	// And it is reported: an institution relying on something it has been told
	// about and not acted on is what an operator needs to see.
	stale, err := w.s.Propagations.StaleDependents(ctx, 100)
	must(t, err)
	var found bool
	for _, s := range stale {
		if s.NotificationID == w.notice.NotificationID {
			found = true
			if s.RelierTenantID != w.relier.ID || s.AppliedLineageSeq != 0 {
				t.Errorf("the stale row says tenant %s at %d", s.RelierTenantID, s.AppliedLineageSeq)
			}
			if s.AckDueAt == nil || s.AckDueAt.After(time.Now()) {
				t.Errorf("the stale row is due at %v", s.AckDueAt)
			}
		}
	}
	if !found {
		t.Fatal("the unanswered notice is not in the stale report")
	}

	// The relier answers late, and the answer counts.
	answered, err := w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: w.relier.ID, NotificationID: w.notice.NotificationID, Outcome: kycchange.OutcomeApplied,
		LineageSeq: *w.notice.ToLineageSeq, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	if answered.State != kycchange.NotificationAcknowledged {
		t.Fatalf("the late answer left the notice %s", answered.State)
	}
	applied, err := w.s.Propagations.AppliedState(ctx, w.relier.ID, w.link)
	must(t, err)
	if applied.AppliedLineageSeq != *w.notice.ToLineageSeq {
		t.Fatalf("the late answer left the dependent at %d", applied.AppliedLineageSeq)
	}
}

// The two rules batch 5 could not reach: a late answer about a position the
// dependent has already passed is recorded as SUPERSEDED_LOCALLY, and nothing
// lowers what it has applied.
func TestALateAnswerBehindWhatWasAppliedLowersNothing(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)
	// The window closes with the first notice unanswered.
	_, err := w.s.Pool.Exec(ctx, `
		UPDATE change_notifications SET ack_due_at = now() - interval '1 minute'
		 WHERE notification_id = $1`, w.notice.NotificationID)
	must(t, err)
	if _, err := w.s.Propagations.CloseWindows(ctx, []uuid.UUID{w.relier.ID}, 10); err != nil {
		t.Fatalf("CloseWindows: %v", err)
	}

	// The relier gets to the later credential another way — a fresh
	// presentation — and records that it stands there.
	_, err = w.s.Pool.Exec(ctx, `
		INSERT INTO dependent_states (link_id, tenant_id, applied_lineage_seq) VALUES ($1,$2,$3)
		ON CONFLICT (link_id) DO UPDATE SET applied_lineage_seq = excluded.applied_lineage_seq`,
		w.link, w.relier.ID, *w.notice.ToLineageSeq+1)
	must(t, err)

	// Now the expired notice is answered, late and behind.
	answered, err := w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: w.relier.ID, NotificationID: w.notice.NotificationID, Outcome: kycchange.OutcomeApplied,
		LineageSeq: *w.notice.ToLineageSeq, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	if answered.Outcome != kycchange.OutcomeSupersededLocally {
		t.Fatalf("a stale answer was recorded as %s", answered.Outcome)
	}
	applied, err := w.s.Propagations.AppliedState(ctx, w.relier.ID, w.link)
	must(t, err)
	if applied.AppliedLineageSeq != *w.notice.ToLineageSeq+1 {
		t.Fatalf("a stale answer moved the dependent to %d", applied.AppliedLineageSeq)
	}
}

// A notice a newer change has already retired retrieves nothing: collecting
// the older successor would move the relier to a credential that is itself
// superseded.
func TestASupersededNoticeRetrievesNothing(t *testing.T) {
	ctx := context.Background()
	w := newToldWithStanding(t)
	older := w.notice

	// The customer changes again before the relier collects anything.
	w.credential = w.successorOf(t)
	w.inScopeChange(t)
	w.s.Propagate(t, w.issuer.ID, w.s.Platform)
	must(t, w.s.Publish(t, w.issuer.ID))

	_, err := w.s.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
		TenantID: w.relier.ID, InstitutionID: w.relier.InstitutionID,
		NotificationID: older.NotificationID, Principal: "prin_relier", CommandID: uuid.NewString()})
	if err == nil || !strings.Contains(err.Error(), kycchange.ReasonNoticeSuperseded) {
		t.Fatalf("retrieving through a superseded notice answered %v", err)
	}
	// The newer one does deliver, and it is the later credential.
	open, err := w.s.Propagations.List(ctx, w.relier.ID, true)
	must(t, err)
	if len(open) != 1 {
		t.Fatalf("%d notices are open", len(open))
	}
	delivery, err := w.s.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
		TenantID: w.relier.ID, InstitutionID: w.relier.InstitutionID,
		NotificationID: open[0].NotificationID, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	if delivery.DeliveryID == uuid.Nil {
		t.Fatal("the newer notice delivered nothing")
	}
}

// A window that has not closed is not closed early: a relier has the whole
// period it was told, and the sweeper leaves it alone until then.
func TestAnOpenWindowIsNotClosedEarly(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)
	closed, err := w.s.Propagations.CloseWindows(ctx, []uuid.UUID{w.relier.ID}, 10)
	must(t, err)
	if closed != 0 {
		t.Fatalf("%d windows closed before their time", closed)
	}
	after, err := w.s.Propagations.List(ctx, w.relier.ID, true)
	must(t, err)
	if len(after) != 1 || after[0].State != kycchange.NotificationDispatched {
		t.Fatalf("the notice is %v", after)
	}
	_, state, _ := w.propagationOf(t, kycchange.ClassReissued)
	if state != string(kycchange.PropagationTracking) {
		t.Errorf("the propagation is %s", state)
	}
	// And it is not in the stale report: nobody is late yet.
	stale, err := w.s.Propagations.StaleDependents(ctx, 100)
	must(t, err)
	for _, s := range stale {
		if s.NotificationID == w.notice.NotificationID {
			t.Fatal("a notice inside its window was reported as stale")
		}
	}
}

// The propagation's window closes when the last dependent's does, not the
// first: two institutions relied on this lineage, and one still has time.
func TestThePropagationWaitsForTheLastWindow(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	second := r.s.RelyingTenant(t)
	again := r.s.Presented(t, r.issuer, second, r.credential, r.block, r.person)
	r.s.Retrieve(t, second, again.TransferID)
	created, err := r.s.Orchestrator.CreateReuseSession(ctx, onboarding.ReuseRequest{
		TenantID: second.ID, InstitutionID: second.InstitutionID, TransferID: again.TransferID,
		Subtype: onboarding.SubtypeClaims, Principal: "prin_second", CommandID: uuid.NewString()})
	must(t, err)
	r.s.Drive(t, second, created.SessionID)

	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)
	propagation, _, _ := r.propagationOf(t, kycchange.ClassReissued)

	// One relier's window runs out; the other's has not.
	first, err := r.s.Propagations.List(ctx, r.relier.ID, true)
	must(t, err)
	if len(first) != 1 {
		t.Fatalf("the first relier has %d notices", len(first))
	}
	_, err = r.s.Pool.Exec(ctx, `
		UPDATE change_notifications SET ack_due_at = now() - interval '1 minute' WHERE notification_id = $1`,
		first[0].NotificationID)
	must(t, err)
	if _, err := r.s.Propagations.CloseWindows(ctx, []uuid.UUID{r.relier.ID, second.ID}, 10); err != nil {
		t.Fatalf("CloseWindows: %v", err)
	}

	var state string
	must(t, r.s.Pool.QueryRow(ctx, `SELECT state FROM change_propagations WHERE propagation_id = $1`,
		propagation).Scan(&state))
	if state != string(kycchange.PropagationTracking) {
		t.Fatalf("the propagation is %s with a dependent still inside its window", state)
	}
	// And when the other's closes too, it times out.
	_, err = r.s.Pool.Exec(ctx, `
		UPDATE change_notifications SET ack_due_at = now() - interval '1 minute'
		 WHERE propagation_id = $1 AND state IN ('DISPATCHED', 'DELIVERED')`, propagation)
	must(t, err)
	if _, err := r.s.Propagations.CloseWindows(ctx, []uuid.UUID{r.relier.ID, second.ID}, 10); err != nil {
		t.Fatalf("CloseWindows: %v", err)
	}
	must(t, r.s.Pool.QueryRow(ctx, `SELECT state FROM change_propagations WHERE propagation_id = $1`,
		propagation).Scan(&state))
	if state != string(kycchange.PropagationTimedOut) {
		t.Fatalf("the propagation is %s once every window has closed", state)
	}
}

// T-KC-12: a presentation of C1 that is in flight when a change revokes C1
// fails closed, and the relier learns nothing from the failure that it could
// not have learned before asking. A credential whose identity has changed is
// not delivered because the paperwork was already under way.
func TestAPresentationOfAChangedCredentialFailsClosed(t *testing.T) {
	ctx := context.Background()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, true)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "inflight-" + uuid.NewString()[:8]
	credentialID, blockID := s.IssuedBound(t, issuer, person)

	// Bank B's presentation is validated and waiting for the holder.
	presented := s.Requested(t, issuer, relier, credentialID, blockID, person)

	// Meanwhile the customer's identity changes at Bank A, which revokes what
	// Bank B is in the middle of relying on.
	s.Change(t, issuer, blockID, "CONTACT_CHANGE", "subject_token",
		testenv.AsPerson("renamed-"+uuid.NewString()[:8]))
	s.Sign(t, issuer.ID)
	s.Follow(t, issuer.ID)
	must(t, s.Publish(t, issuer.ID))

	var state string
	must(t, s.Pool.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`,
		credentialID).Scan(&state))
	if state == "ACTIVE" {
		t.Fatal("the change left the presented credential active")
	}

	// The holder goes on with the flow, and it fails closed: nothing is
	// delivered.
	_ = s.Attempt(t, presented, person)
	s.Settle(t, presented.TransferID)

	var transferState string
	must(t, s.Pool.QueryRow(ctx, `SELECT state FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
		presented.TransferID).Scan(&transferState))
	var deliveries int
	must(t, s.Pool.QueryRow(ctx, `SELECT count(*) FROM deliveries WHERE transfer_session_id = $1`,
		presented.TransferID).Scan(&deliveries))
	if deliveries != 0 {
		t.Fatalf("a delivery was made from a changed credential (transfer %s)", transferState)
	}

	// And what the relier is told says nothing about the credential's status:
	// before the holder was verified it is the same coarse answer as any other
	// incomplete presentation, so a relier cannot use a transfer to ask
	// whether a credential is still good.
	status, _ := transfer.RelierStatusFor(transfer.State(transferState), false, false)
	if status != transfer.RelierNotCompleted {
		t.Fatalf("the relier is told %s about a transfer in %s", status, transferState)
	}
}

// T-KC-15: the hand-off is not lost if the platform stops between committing
// the successor and propagating it. The event is in the same outbox as the
// credential, so the next run finds it and the relier is still told.
func TestAStopBetweenTheSuccessorAndThePropagationLosesNothing(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	// The change runs to its hand-off and stops there: nothing has propagated.
	r.change(t, "CONTACT_CHANGE", "subject_token", testenv.AsPerson("renamed-"+uuid.NewString()[:8]))
	r.s.Sign(t, r.issuer.ID)
	r.s.FollowOnly(t, r.issuer.ID)

	var handed int
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM domain_events WHERE tenant_id = $1 AND event_type = 'KYCIdentityChanged'`,
		r.issuer.ID).Scan(&handed))
	if handed != 1 {
		t.Fatalf("%d hand-offs were committed", handed)
	}
	// The predecessor's revocation has already propagated — it is news of its
	// own, and it happened when the version was appended. The successor's has
	// not: that is what stopped.
	var propagations int
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM change_propagations WHERE lineage_id = $1 AND class = 'REISSUED'`,
		r.lineage).Scan(&propagations))
	if propagations != 0 {
		t.Fatalf("%d re-issuance propagations exist before anything propagated", propagations)
	}

	// The platform comes back and reads its outbox.
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)
	notices, err := r.s.Propagations.List(ctx, r.relier.ID, true)
	must(t, err)
	if len(notices) != 1 || notices[0].Class != kycchange.ClassReissued {
		t.Fatalf("the relier's inbox holds %+v", notices)
	}
}
