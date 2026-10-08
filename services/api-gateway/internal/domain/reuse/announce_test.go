package reuse_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/webhook"
)

// announcing records what the router asked to be announced, so a test can see
// both that it happened and what it said.
type announcing struct {
	calls []announced
	err   error
}

type announced struct {
	tenant   uuid.UUID
	event    string
	sourceID uuid.UUID
	count    int
}

func (a *announcing) QueueIn(_ context.Context, _ webhook.DB, tenantID, sourceEventID uuid.UUID,
	eventType string, count int) (int, error) {
	a.calls = append(a.calls, announced{tenant: tenantID, event: eventType,
		sourceID: sourceEventID, count: count})
	return 1, a.err
}

// P2.3: a notice the router writes is announced to the relier, in the same
// transaction — so a bank learns its customer's credential was revoked when it
// happens rather than when it next happens to look.
//
// And the announcement says only that something is waiting. §8.4 spends its
// effort keeping a notice coarse — the class of thing, never the issuer's own
// reason code — and a webhook that said more would undo all of it.
func TestANoticeIsAnnouncedToTheRelier(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	spy := &announcing{}
	l.s.Router = l.s.Router.WithAnnouncer(spy)

	must(t, l.s.Statuses.Revoke(ctx, l.statusRequest(credential.ReasonIssuerRevoked)))
	l.route(t)

	if len(spy.calls) == 0 {
		t.Fatal("a notice was written and the relier was not told")
	}
	for _, c := range spy.calls {
		if c.tenant != l.relier.ID {
			t.Fatalf("the announcement went to tenant %s, not the relier %s", c.tenant, l.relier.ID)
		}
		if c.event != webhook.EventNotice {
			t.Fatalf("the announcement names event %q", c.event)
		}
		if c.sourceID == uuid.Nil {
			t.Fatal("the announcement names no source event, so a redelivery would notify twice")
		}
		if c.count != 1 {
			t.Fatalf("the announcement says %d things are waiting", c.count)
		}
	}
}

// The issuer is not told. Who relied on its credential is still none of its
// business, webhooks or not.
func TestTheIssuerIsNotAnnouncedTo(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	spy := &announcing{}
	l.s.Router = l.s.Router.WithAnnouncer(spy)

	must(t, l.s.Statuses.Revoke(ctx, l.statusRequest(credential.ReasonIssuerRevoked)))
	l.route(t)

	for _, c := range spy.calls {
		if c.tenant == l.issuer.ID {
			t.Fatal("the issuer was told that someone had relied on its credential")
		}
	}
}

// A router with no announcer behaves exactly as Phase 1 did: the notice is
// written and nobody is telephoned. A deployment without webhooks must not
// break.
func TestWithoutAnAnnouncerTheNoticeIsStillWritten(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)
	must(t, l.s.Statuses.Revoke(ctx, l.statusRequest(credential.ReasonIssuerRevoked)))
	l.route(t)
	if len(l.notices(t)) == 0 {
		t.Fatal("no notice was written")
	}
}
