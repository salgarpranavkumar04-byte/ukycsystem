package reuse_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// §24's cascade: the holder takes back the consent the reliance rests on. The
// link is kept and no longer relied on — the relier still has to be able to say
// what it once relied on and why — and the relier is told.
func TestAWithdrawnConsentEndsTheReliance(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	must(t, l.s.Deliveries.WithdrawConsent(ctx, l.transfer.Holder.Holder, uuid.NewString()))
	l.s.Route(t, l.relier.ID, l.issuer.ID, l.s.Platform)

	if state := l.linkState(t); state != string(reliance.StateRetentionOnly) {
		t.Fatalf("after the withdrawal the link is %s", state)
	}
	var retention *string
	must(t, l.s.Pool.QueryRow(ctx, `SELECT retention_until::text FROM reliance_links WHERE link_id = $1`,
		l.linkID).Scan(&retention))
	if retention == nil {
		t.Error("the kept link has no retention date")
	}
	var active bool
	must(t, l.s.Pool.QueryRow(ctx, `SELECT active FROM reliance_routes WHERE link_id = $1`, l.linkID).Scan(&active))
	if active {
		t.Error("a link nobody relies on is still routed to")
	}

	var told int
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM institution_notices
		 WHERE tenant_id = $1 AND notice_type = $2 AND subject_id = $3`,
		l.relier.ID, reliance.NoticeConsentWithdrawn, l.linkID).Scan(&told))
	if told != 1 {
		t.Fatalf("%d withdrawal notices", told)
	}
	var reason string
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT reason_code FROM reliance_link_events WHERE link_id = $1 ORDER BY seq DESC LIMIT 1`,
		l.linkID).Scan(&reason))
	if reason != reliance.ReasonConsentWithdrawn {
		t.Fatalf("the history says %s", reason)
	}
}

// A relier that closes its own customer's block has no reliance to keep about
// them either: the links follow the block, in the block's own transaction.
func TestAClosedBlockEndsItsLinks(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	must(t, l.s.Blocks.Close(ctx, identityblock.LifecycleRequest{TenantID: l.relier.ID,
		InstitutionID: l.relier.InstitutionID, BlockID: l.block, ReasonCode: "CUSTOMER_REQUEST",
		Principal: "prin_relier", CommandID: uuid.NewString()}))

	if state := l.linkState(t); state != string(reliance.StateRetentionOnly) {
		t.Fatalf("after the block closed, the link is %s", state)
	}
	var reason string
	must(t, l.s.Pool.QueryRow(ctx, `
		SELECT reason_code FROM reliance_link_events WHERE link_id = $1 ORDER BY seq DESC LIMIT 1`,
		l.linkID).Scan(&reason))
	if reason != reliance.ReasonBlockClosed {
		t.Fatalf("the history says %s", reason)
	}
}

// A block suspended while something is looked into is still the relier's
// customer: the reliance is what it was, and stays.
func TestASuspendedBlockLeavesItsLinksAlone(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	must(t, l.s.Blocks.Suspend(ctx, identityblock.LifecycleRequest{TenantID: l.relier.ID,
		InstitutionID: l.relier.InstitutionID, BlockID: l.block, ReasonCode: "INVESTIGATION",
		Principal: "prin_relier", CommandID: uuid.NewString()}))

	if state := l.linkState(t); state != string(reliance.StateActive) {
		t.Fatalf("a suspended block left its link %s", state)
	}
}

// The sweeps: reliance runs out on its own date, and the record is closed once
// its retention has passed. Neither is a deletion, and neither happens early.
func TestTheSweepsExpireAndCloseLinks(t *testing.T) {
	ctx := context.Background()
	l := newLinked(t)

	// Nothing is due yet.
	n, err := l.s.Links.ExpireDue(ctx, l.s.App, []uuid.UUID{l.relier.ID}, 100)
	must(t, err)
	if state := l.linkState(t); state != string(reliance.StateActive) || n != 0 {
		t.Fatalf("the sweep expired %d links; this one is %s", n, state)
	}

	// Its validity passes.
	_, err = l.s.Pool.Exec(ctx, `
		UPDATE reliance_links SET valid_from = now() - interval '30 days',
			reliance_valid_until = now() - interval '1 minute', version = version + 1 WHERE link_id = $1`, l.linkID)
	must(t, err)
	n, err = l.s.Links.ExpireDue(ctx, l.s.App, []uuid.UUID{l.relier.ID}, 100)
	must(t, err)
	if n < 1 || l.linkState(t) != string(reliance.StateExpired) {
		t.Fatalf("the sweep expired %d links; this one is %s", n, l.linkState(t))
	}
	var active bool
	must(t, l.s.Pool.QueryRow(ctx, `SELECT active FROM reliance_routes WHERE link_id = $1`, l.linkID).Scan(&active))
	if active {
		t.Error("an expired link is still routed to")
	}

	// An expired link is not closed while it is not kept: closure is for the
	// records the relier is holding on to.
	if _, err := l.s.Links.CloseDue(ctx, l.s.App, []uuid.UUID{l.relier.ID}, 100); err != nil {
		t.Fatal(err)
	}
	if state := l.linkState(t); state != string(reliance.StateExpired) {
		t.Fatalf("the closure sweep moved an expired link to %s", state)
	}

	// Kept, then its retention passes.
	must(t, l.s.Links.Apply(ctx, l.s.App, reliance.Move{TenantID: l.relier.ID,
		InstitutionID: l.relier.InstitutionID, LinkID: l.linkID, Trigger: reliance.TriggerRetentionOnly,
		Actor:  applier.Actor{Kind: fsm.ActorService, ID: "svc_test"},
		Reason: reliance.ReasonConsentWithdrawn, CommandID: uuid.NewString()}))
	if _, err := l.s.Links.CloseDue(ctx, l.s.App, []uuid.UUID{l.relier.ID}, 100); err != nil {
		t.Fatal(err)
	}
	if state := l.linkState(t); state != string(reliance.StateRetentionOnly) {
		t.Fatalf("a link was closed before its retention passed: %s", state)
	}
	_, err = l.s.Pool.Exec(ctx, `
		UPDATE reliance_links SET retention_until = now() - interval '1 minute', version = version + 1
		 WHERE link_id = $1`, l.linkID)
	must(t, err)
	n, err = l.s.Links.CloseDue(ctx, l.s.App, []uuid.UUID{l.relier.ID}, 100)
	must(t, err)
	if n < 1 || l.linkState(t) != string(reliance.StateClosed) {
		t.Fatalf("the sweep closed %d links; this one is %s", n, l.linkState(t))
	}
	// And the record is still there: closed is not deleted.
	var rows int
	must(t, l.s.Pool.QueryRow(ctx, `SELECT count(*) FROM reliance_link_basis WHERE link_id = $1`,
		l.linkID).Scan(&rows))
	if rows == 0 {
		t.Error("closing the link took its provenance with it")
	}
}
