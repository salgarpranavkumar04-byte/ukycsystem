package kycchange_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/domain/onboarding"
)

// told is a relier with one upstream change waiting in its inbox.
type told struct {
	relied
	notice kycchange.Notice
}

func newTold(t *testing.T) told {
	t.Helper()
	r := newRelied(t)
	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)
	notices, err := r.s.Propagations.List(context.Background(), r.relier.ID, true)
	must(t, err)
	if len(notices) != 1 {
		t.Fatalf("the relier's inbox holds %d notices", len(notices))
	}
	return told{relied: r, notice: notices[0]}
}

// T-KC-05: what the relier reads. Its own link, an opaque handle for the
// lineage, the sequence numbers, claim names in its own scope — and nothing of
// the issuer's customer, the issuer's lineage or any other institution.
func TestTheInboxNamesNothingItShouldNot(t *testing.T) {
	w := newTold(t)

	if w.notice.State != kycchange.NotificationDispatched {
		t.Fatalf("the notice is %s", w.notice.State)
	}
	if w.notice.LinkID != w.link || w.notice.Class != kycchange.ClassReissued {
		t.Errorf("the notice is about link %s, class %s", w.notice.LinkID, w.notice.Class)
	}
	if w.notice.AckDueAt == nil || !w.notice.AckDueAt.After(time.Now()) {
		t.Errorf("the notice is due at %v", w.notice.AckDueAt)
	}
	if len(w.notice.LineageRef) != 32 {
		t.Errorf("the lineage handle is %d bytes", len(w.notice.LineageRef))
	}
	// The handle is not the issuer's lineage id, and the notice carries no
	// claim value and no identifier of the issuer's own records.
	if string(w.notice.LineageRef) == w.lineage.String() {
		t.Error("the notice names the issuer's own lineage")
	}
	if len(w.notice.ChangedClaimsInScope) == 0 {
		t.Error("the notice names no changed claim")
	}
	for _, claim := range w.notice.ChangedClaimsInScope {
		if claim == "" {
			t.Error("the notice carries an empty claim name")
		}
	}
}

// The inbox is read in sequence order, which is the order the changes happened
// — never by time of arrival.
func TestTheInboxIsReadInSequenceOrder(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)
	w.credential = w.successorOf(t)
	w.inScopeChange(t)
	w.s.Propagate(t, w.issuer.ID, w.s.Platform)

	notices, err := w.s.Propagations.List(ctx, w.relier.ID, false)
	must(t, err)
	if len(notices) < 2 {
		t.Fatalf("the inbox holds %d notices", len(notices))
	}
	for i := 1; i < len(notices); i++ {
		if notices[i].PropagationSeq < notices[i-1].PropagationSeq {
			t.Fatalf("notice %d is sequence %d after %d", i, notices[i].PropagationSeq,
				notices[i-1].PropagationSeq)
		}
	}
	// The older one was superseded by the newer, and the unanswered view shows
	// only what is still the relier's to act on.
	unanswered, err := w.s.Propagations.List(ctx, w.relier.ID, true)
	must(t, err)
	if len(unanswered) != 1 {
		t.Fatalf("%d notices are still open", len(unanswered))
	}
}

// The first read records that the news was delivered; reading it again changes
// nothing. What the relier has seen is part of the record.
func TestTheFirstReadIsWhatDeliversIt(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)

	first, err := w.s.Propagations.Fetch(ctx, w.relier.ID, w.notice.NotificationID, "prin_relier",
		uuid.NewString())
	must(t, err)
	if first.State != kycchange.NotificationDelivered {
		t.Fatalf("the notice is %s after being read", first.State)
	}
	again, err := w.s.Propagations.Fetch(ctx, w.relier.ID, w.notice.NotificationID, "prin_relier",
		uuid.NewString())
	must(t, err)
	if again.State != kycchange.NotificationDelivered {
		t.Fatalf("the notice is %s after a second read", again.State)
	}
	// Another institution's notice is absent, not refused.
	other := w.s.RelyingTenant(t)
	if _, err := w.s.Propagations.Fetch(ctx, other.ID, w.notice.NotificationID, "prin_other",
		uuid.NewString()); err == nil {
		t.Fatal("another institution read this relier's notice")
	}
}

// The relier applies the change and says so: the acknowledgement is its own
// statement, and its dependent state moves to the position it applied.
func TestAnAcknowledgementMovesWhatTheRelierStandsOn(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)

	answered, err := w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: w.relier.ID, NotificationID: w.notice.NotificationID, Outcome: kycchange.OutcomeApplied,
		LineageSeq: *w.notice.ToLineageSeq, Principal: "prin_relier", CommandID: uuid.NewString(),
	})
	must(t, err)
	if answered.State != kycchange.NotificationAcknowledged || answered.Outcome != kycchange.OutcomeApplied {
		t.Fatalf("the notice is %s (%s)", answered.State, answered.Outcome)
	}
	applied, err := w.s.Propagations.AppliedState(ctx, w.relier.ID, w.link)
	must(t, err)
	if applied.AppliedLineageSeq != *w.notice.ToLineageSeq {
		t.Fatalf("the dependent stands on %d", applied.AppliedLineageSeq)
	}
	if applied.LastNotificationID == nil || *applied.LastNotificationID != w.notice.NotificationID {
		t.Errorf("the dependent's state names %v", applied.LastNotificationID)
	}
	// Every dependent has answered, so the propagation is complete.
	_, state, _ := w.propagationOf(t, kycchange.ClassReissued)
	if state != string(kycchange.PropagationCompleted) {
		t.Errorf("the propagation is %s", state)
	}
}

// T-KC-08's other half: the same acknowledgement twice is one answer.
func TestAcknowledgingTwiceIsOneAnswer(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)
	ack := kycchange.AckRequest{TenantID: w.relier.ID, NotificationID: w.notice.NotificationID,
		Outcome: kycchange.OutcomeApplied, LineageSeq: *w.notice.ToLineageSeq, Principal: "prin_relier",
		CommandID: uuid.NewString()}
	first, err := w.s.Propagations.Acknowledge(ctx, ack)
	must(t, err)
	second, err := w.s.Propagations.Acknowledge(ctx, ack)
	must(t, err)
	if second.State != first.State || !second.AcknowledgedAt.Equal(*first.AcknowledgedAt) {
		t.Fatalf("the second answer changed the record: %v then %v", first.AcknowledgedAt, second.AcknowledgedAt)
	}
	// And a different command for the same notice is still one answer.
	ack.CommandID = uuid.NewString()
	ack.Outcome = kycchange.OutcomeStoppedReliance
	third, err := w.s.Propagations.Acknowledge(ctx, ack)
	must(t, err)
	if third.Outcome != kycchange.OutcomeApplied {
		t.Fatalf("an answered notice was answered again as %s", third.Outcome)
	}
}

// T-KC-10: a stale acknowledgement never lowers what a dependent has applied.
// The relier has already moved to a later position — through a fresh
// presentation, say — and answers an older notice afterwards.
func TestAStaleAcknowledgementLowersNothing(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)
	// A second change, which the relier applies first.
	w.credential = w.successorOf(t)
	w.inScopeChange(t)
	w.s.Propagate(t, w.issuer.ID, w.s.Platform)
	open, err := w.s.Propagations.List(ctx, w.relier.ID, true)
	must(t, err)
	if len(open) != 1 {
		t.Fatalf("%d notices are open", len(open))
	}
	newer := open[0]
	_, err = w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: w.relier.ID, NotificationID: newer.NotificationID, Outcome: kycchange.OutcomeApplied,
		LineageSeq: *newer.ToLineageSeq, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)

	applied, err := w.s.Propagations.AppliedState(ctx, w.relier.ID, w.link)
	must(t, err)
	if applied.AppliedLineageSeq != *newer.ToLineageSeq {
		t.Fatalf("the dependent stands on %d", applied.AppliedLineageSeq)
	}

	// Now the older notice is answered late. It was superseded when the newer
	// change arrived, so the answer changes nothing at all.
	late, err := w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: w.relier.ID, NotificationID: w.notice.NotificationID, Outcome: kycchange.OutcomeApplied,
		LineageSeq: *w.notice.ToLineageSeq, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	if late.State != kycchange.NotificationSuperseded {
		t.Fatalf("the older notice is %s", late.State)
	}
	after, err := w.s.Propagations.AppliedState(ctx, w.relier.ID, w.link)
	must(t, err)
	if after.AppliedLineageSeq != applied.AppliedLineageSeq {
		t.Fatalf("a stale answer moved the dependent from %d to %d", applied.AppliedLineageSeq,
			after.AppliedLineageSeq)
	}
}

// An acknowledgement that claims a position behind the notice's own is a
// mistake the platform will not record: the notice is about position N, and an
// answer about N-1 is not an answer to it.
func TestAnAcknowledgementBehindItsNoticeIsRefused(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)
	_, err := w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: w.relier.ID, NotificationID: w.notice.NotificationID, Outcome: kycchange.OutcomeApplied,
		LineageSeq: *w.notice.ToLineageSeq - 1, Principal: "prin_relier", CommandID: uuid.NewString()})
	if err == nil {
		t.Fatal("an answer behind the notice was recorded")
	}
	// A position of zero is not a position, and an unknown outcome is not an
	// answer.
	if _, err := w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: w.relier.ID, NotificationID: w.notice.NotificationID, Outcome: kycchange.OutcomeApplied,
		LineageSeq: 0, Principal: "prin_relier", CommandID: uuid.NewString()}); err == nil {
		t.Error("an answer that named no position was accepted")
	}
	for _, outcome := range []string{"", "MAYBE"} {
		if _, err := w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
			TenantID: w.relier.ID, NotificationID: w.notice.NotificationID, Outcome: outcome,
			LineageSeq: 2, Principal: "prin_relier", CommandID: uuid.NewString()}); err == nil {
			t.Errorf("%q was accepted as an outcome", outcome)
		}
	}
}

// Declining, stopping reliance and rejecting are answers about the notice, not
// about the customer's position: they are recorded, and the dependent stands
// where it stood.
func TestAnswersOtherThanAppliedMoveNothing(t *testing.T) {
	ctx := context.Background()
	for _, outcome := range []string{kycchange.OutcomeDeclinedByPolicy, kycchange.OutcomeStoppedReliance,
		kycchange.OutcomeRejectedInvalid} {
		t.Run(outcome, func(t *testing.T) {
			w := newTold(t)
			answered, err := w.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{
				TenantID: w.relier.ID, NotificationID: w.notice.NotificationID, Outcome: outcome,
				LineageSeq: *w.notice.ToLineageSeq, Principal: "prin_relier", CommandID: uuid.NewString()})
			must(t, err)
			if answered.Outcome != outcome {
				t.Fatalf("the answer is %s", answered.Outcome)
			}
			if _, err := w.s.Propagations.AppliedState(ctx, w.relier.ID, w.link); err == nil {
				t.Fatal("an answer that applied nothing moved the dependent")
			}
		})
	}
}

// A notification for a relier whose tenant has ended waits with its backoff
// rather than being dispatched into nowhere.
func TestANotificationForAnEndedTenantIsNotDispatched(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	_, err := r.s.Pool.Exec(ctx, `UPDATE tenants SET status = 'SUSPENDED' WHERE tenant_id = $1`, r.relier.ID)
	must(t, err)

	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	var state string
	var attempts int
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT n.state, n.attempts FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		 WHERE n.link_id = $1 AND g.class = 'REISSUED'`, r.link).Scan(&state, &attempts))
	if state != string(kycchange.NotificationRetryPending) || attempts != 1 {
		t.Fatalf("the notification is %s after %d attempts", state, attempts)
	}
	// Nothing is in the relier's inbox, because nothing was dispatched.
	notices, err := r.s.Propagations.List(ctx, r.relier.ID, true)
	must(t, err)
	if len(notices) != 0 {
		t.Fatalf("%d notices reached an ended tenant", len(notices))
	}
	// The tenant is back, and the next dispatch finds it.
	_, err = r.s.Pool.Exec(ctx, `UPDATE tenants SET status = 'ACTIVE' WHERE tenant_id = $1`, r.relier.ID)
	must(t, err)
	_, err = r.s.Pool.Exec(ctx, `UPDATE change_notifications SET available_at = now() WHERE link_id = $1`, r.link)
	must(t, err)
	if _, err := r.s.Propagations.DispatchDue(ctx, []uuid.UUID{r.relier.ID}, 10); err != nil {
		t.Fatalf("DispatchDue: %v", err)
	}
	notices, err = r.s.Propagations.List(ctx, r.relier.ID, true)
	must(t, err)
	if len(notices) != 1 {
		t.Fatalf("%d notices after the tenant came back", len(notices))
	}
}

// A relier that never comes back: the notification is offered until the
// platform's attempts are spent, then recorded as failed — and the propagation
// says that nothing could be delivered to anyone, which is an operator's
// problem rather than a quiet success.
func TestDispatchThatCannotSucceedEndsAsFailed(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	_, err := r.s.Pool.Exec(ctx, `UPDATE tenants SET status = 'SUSPENDED' WHERE tenant_id = $1`, r.relier.ID)
	must(t, err)
	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	// Every attempt this deployment will make, with its backoff cleared so the
	// test does not wait for an hour.
	r.s.Propagations.WithDispatchAttempts(3)
	for range 4 {
		_, err = r.s.Pool.Exec(ctx, `
			UPDATE change_notifications SET available_at = now() WHERE link_id = $1`, r.link)
		must(t, err)
		if _, err := r.s.Propagations.DispatchDue(ctx, []uuid.UUID{r.relier.ID}, 10); err != nil {
			t.Fatalf("DispatchDue: %v", err)
		}
	}
	var state string
	var attempts int
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT n.state, n.attempts FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		 WHERE n.link_id = $1 AND g.class = 'REISSUED'`, r.link).Scan(&state, &attempts))
	if state != string(kycchange.NotificationFailed) {
		t.Fatalf("the notification is %s after %d attempts", state, attempts)
	}
	_, propagationState, _ := r.propagationOf(t, kycchange.ClassReissued)
	if propagationState != string(kycchange.PropagationNotifyFailed) {
		t.Errorf("the propagation is %s", propagationState)
	}
}

// A notification waiting out its backoff is not offered again before it is
// due: a relier whose tenant has just come back is not hammered, and the
// attempt count means what it says.
func TestANotificationWaitsOutItsBackoff(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	_, err := r.s.Pool.Exec(ctx, `UPDATE tenants SET status = 'SUSPENDED' WHERE tenant_id = $1`, r.relier.ID)
	must(t, err)
	r.inScopeChange(t)
	r.s.Propagate(t, r.issuer.ID, r.s.Platform)

	var attempts int
	var due, dispatched time.Time
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT n.attempts, n.available_at, n.created_at FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		 WHERE n.link_id = $1 AND g.class = 'REISSUED'`, r.link).Scan(&attempts, &due, &dispatched))
	// The backoff is counted from the attempt, not from the assertion: how
	// long the rest of the suite takes is not this rule's business.
	if attempts != 1 || !due.After(dispatched) {
		t.Fatalf("after one attempt: %d attempts, next due %v", attempts, due)
	}
	// The tenant is back, and the backoff has not run out.
	_, err = r.s.Pool.Exec(ctx, `UPDATE tenants SET status = 'ACTIVE' WHERE tenant_id = $1`, r.relier.ID)
	must(t, err)
	_, err = r.s.Pool.Exec(ctx, `
		UPDATE change_notifications SET available_at = now() + interval '1 hour' WHERE link_id = $1`, r.link)
	must(t, err)
	if _, err := r.s.Propagations.DispatchDue(ctx, []uuid.UUID{r.relier.ID}, 10); err != nil {
		t.Fatalf("DispatchDue: %v", err)
	}
	var state string
	must(t, r.s.Pool.QueryRow(ctx, `
		SELECT n.state, n.attempts FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		 WHERE n.link_id = $1 AND g.class = 'REISSUED'`, r.link).Scan(&state, &attempts))
	if state != string(kycchange.NotificationRetryPending) || attempts != 1 {
		t.Fatalf("a notification was offered before it was due: %s after %d attempts", state, attempts)
	}
}

// Reading a notice twice records one delivery. When the relier first saw the
// news is part of the record, and a second read is not a second delivery.
func TestASecondReadRecordsNothing(t *testing.T) {
	ctx := context.Background()
	w := newTold(t)
	for range 3 {
		if _, err := w.s.Propagations.Fetch(ctx, w.relier.ID, w.notice.NotificationID, "prin_relier",
			uuid.NewString()); err != nil {
			t.Fatalf("Fetch: %v", err)
		}
	}
	var deliveries int
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM domain_events
		 WHERE aggregate_id = $1 AND event_type = 'ChangeNotificationDelivered'`,
		w.notice.NotificationID).Scan(&deliveries))
	if deliveries != 1 {
		t.Fatalf("three reads recorded %d deliveries", deliveries)
	}
}

// A propagation is complete when every dependent has answered, and not before.
// Two institutions relied on this lineage; one answering is not all of them.
func TestAPropagationWaitsForEveryDependent(t *testing.T) {
	ctx := context.Background()
	r := newRelied(t)
	// A second institution relies on the same credential.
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

	propagation, state, _ := r.propagationOf(t, kycchange.ClassReissued)
	if state != string(kycchange.PropagationTracking) {
		t.Fatalf("the propagation is %s", state)
	}
	var notices int
	must(t, r.s.Pool.QueryRow(ctx, `SELECT count(*) FROM change_notifications WHERE propagation_id = $1`,
		propagation).Scan(&notices))
	if notices != 2 {
		t.Fatalf("%d institutions were told", notices)
	}

	// The first answers; the propagation waits for the other.
	first, err := r.s.Propagations.List(ctx, r.relier.ID, true)
	must(t, err)
	if len(first) != 1 {
		t.Fatalf("the first relier has %d notices", len(first))
	}
	_, err = r.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{TenantID: r.relier.ID,
		NotificationID: first[0].NotificationID, Outcome: kycchange.OutcomeApplied,
		LineageSeq: *first[0].ToLineageSeq, Principal: "prin_relier", CommandID: uuid.NewString()})
	must(t, err)
	_, state, _ = r.propagationOf(t, kycchange.ClassReissued)
	if state != string(kycchange.PropagationTracking) {
		t.Fatalf("the propagation is %s with one dependent still to answer", state)
	}

	// And when the second answers, it is done.
	other, err := r.s.Propagations.List(ctx, second.ID, true)
	must(t, err)
	if len(other) != 1 {
		t.Fatalf("the second relier has %d notices", len(other))
	}
	_, err = r.s.Propagations.Acknowledge(ctx, kycchange.AckRequest{TenantID: second.ID,
		NotificationID: other[0].NotificationID, Outcome: kycchange.OutcomeDeclinedByPolicy,
		LineageSeq: *other[0].ToLineageSeq, Principal: "prin_second", CommandID: uuid.NewString()})
	must(t, err)
	_, state, _ = r.propagationOf(t, kycchange.ClassReissued)
	if state != string(kycchange.PropagationCompleted) {
		t.Fatalf("the propagation is %s once every dependent has answered", state)
	}
}
