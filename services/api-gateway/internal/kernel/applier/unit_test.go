package applier_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// creation builds an institution creation for a fixture, with a given command id.
func (f *fixture) creation(commandID string) applier.Creation[institution.State] {
	cmd := f.command(institution.TriggerRegister)
	cmd.CommandID = commandID
	return applier.Creation[institution.State]{
		Machine:  institution.Machine,
		Table:    "institutions",
		IDColumn: "institution_id",
		ID:       f.instID,
		TenantID: f.tenantID,
		Command:  cmd,
		Insert: func(ctx context.Context, tx pgx.Tx, state institution.State) error {
			_, err := tx.Exec(ctx,
				`INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
				 VALUES ($1,$2,$3,$4,$5,'dev')`,
				f.instID, f.tenantID, "LEI-"+f.instID.String(), "Test Bank", string(state))
			return err
		},
	}
}

// lockRef names the fixture's institution for Unit.Lock.
func (f *fixture) lockRef() applier.LockRef {
	return applier.LockRef{
		Ref:      applier.Ref{TenantID: f.tenantID, AggregateType: institution.Machine.Name(), ID: f.instID},
		Table:    "institutions",
		IDColumn: "institution_id",
	}
}

func (f *fixture) exists(t *testing.T) bool {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM institutions WHERE institution_id = $1`, f.instID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n == 1
}

func TestAUnitCommitsEveryTransitionTogether(t *testing.T) {
	a := newFixture(t)
	b := newFixture(t)

	err := a.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
		if _, err := applier.CreateIn(ctx, u, a.creation(uuid.NewString())); err != nil {
			return err
		}
		_, err := applier.CreateIn(ctx, u, b.creation(uuid.NewString()))
		return err
	})
	if err != nil {
		t.Fatalf("RunUnit: %v", err)
	}

	if !a.exists(t) || !b.exists(t) {
		t.Fatal("a committed unit left one of its aggregates unwritten")
	}

	// Audit was deferred to commit; both chains must still be complete and valid.
	for _, f := range []*fixture{a, b} {
		links := f.chain(t)
		if len(links) != 1 {
			t.Fatalf("tenant has %d audit records, want 1", len(links))
		}
		if err := audit.VerifyChain(audit.Genesis(), links); err != nil {
			t.Fatalf("chain does not verify: %v", err)
		}
	}
}

func TestAFailureAnywhereInAUnitRollsBackAllOfIt(t *testing.T) {
	// The whole point of a unit: a completed check without its evidence must
	// not be a state the database can hold.
	a := newFixture(t)
	b := newFixture(t)
	boom := errors.New("second write failed")

	err := a.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
		if _, err := applier.CreateIn(ctx, u, a.creation(uuid.NewString())); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want the injected failure", err)
	}

	if a.exists(t) {
		t.Fatal("the first transition committed although the unit failed")
	}
	if len(a.chain(t)) != 0 {
		t.Fatal("audit records were written for a unit that rolled back")
	}
	_ = b
}

func TestAReplayedUnitDoesNotApplyTwice(t *testing.T) {
	f := newFixture(t)
	cmd := uuid.NewString()

	var first, second applier.Result[institution.State]
	run := func(out *applier.Result[institution.State]) error {
		return f.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
			res, err := applier.CreateIn(ctx, u, f.creation(cmd))
			*out = res
			return err
		})
	}

	if err := run(&first); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if err := run(&second); err != nil {
		t.Fatalf("replay: %v", err)
	}

	if !second.Replayed {
		t.Fatal("the replayed unit was not reported as a replay")
	}
	if second.EventID != first.EventID {
		t.Fatal("the replay produced a second event")
	}
	if n := len(f.chain(t)); n != 1 {
		t.Fatalf("%d audit records after a unit and its replay, want 1", n)
	}
}

func TestAUnitRejectsIllegalTransitionsLikeApplyDoes(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	err := f.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, f.lockRef()); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, f.change(institution.TriggerApprove))
		return err
	})
	if !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("got %v, want ILLEGAL_TRANSITION", err)
	}
}

func TestUnitsSpanningTwoTenantsInOppositeOrdersDoNotDeadlock(t *testing.T) {
	// The claim the deferred-audit design rests on: aggregate rows first, chain
	// heads last and in tenant order. Two units walking the same two aggregates
	// in opposite orders would deadlock under a naive design.
	a := newFixture(t)
	b := newFixture(t)
	a.create(t)
	b.create(t)
	a.advance(t, institution.TriggerSubmitProof)
	b.advance(t, institution.TriggerSubmitProof)
	a.advance(t, institution.TriggerApprove)
	b.advance(t, institution.TriggerApprove)

	const rounds = 60
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		deadlocks []error
		committed int
	)

	cycle := func(first, second *fixture, round int) {
		defer wg.Done()
		trigger := institution.TriggerSuspend
		if round%2 == 1 {
			trigger = institution.TriggerReinstate
		}
		err := first.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
			// Passed in the unit's own order; Lock sorts them canonically.
			if err := u.Lock(ctx, first.lockRef(), second.lockRef()); err != nil {
				return err
			}
			if _, err := applier.ApplyIn(ctx, u, first.change(trigger)); err != nil {
				return err
			}
			_, err := applier.ApplyIn(ctx, u, second.change(trigger))
			return err
		})

		mu.Lock()
		defer mu.Unlock()
		var pgErr *pgconn.PgError
		switch {
		case err == nil:
			committed++
		case errors.As(err, &pgErr) && pgErr.Code == "40P01":
			deadlocks = append(deadlocks, err)
		}
	}

	for round := range rounds {
		wg.Add(2)
		go cycle(a, b, round)
		go cycle(b, a, round)
	}
	wg.Wait()

	if len(deadlocks) > 0 {
		t.Fatalf("%d deadlocks between units spanning two tenants; first: %v", len(deadlocks), deadlocks[0])
	}
	if committed == 0 {
		t.Fatal("no unit committed; the test exercised nothing")
	}
	t.Logf("%d of %d units committed under contention", committed, rounds*2)

	for _, f := range []*fixture{a, b} {
		if err := audit.VerifyChain(audit.Genesis(), f.chain(t)); err != nil {
			t.Fatalf("a chain does not verify after the race: %v", err)
		}
	}
}

func TestApplyingToAnUnlockedRowIsRefused(t *testing.T) {
	// The lock order is only a guarantee if skipping it is impossible.
	f := newFixture(t)
	f.create(t)

	err := f.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
		_, err := applier.ApplyIn(ctx, u, f.change(institution.TriggerSubmitProof))
		return err
	})
	if !errors.Is(err, applier.ErrUnlocked) {
		t.Fatalf("got %v, want ErrUnlocked", err)
	}
	if _, v := f.state(t); v != 1 {
		t.Fatal("a transition on an unlocked row was applied")
	}
}

func TestLockMayBeTakenOnlyOnce(t *testing.T) {
	// A second Lock could take a row sorting before one already held.
	a := newFixture(t)
	b := newFixture(t)
	a.create(t)
	b.create(t)

	err := a.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, a.lockRef()); err != nil {
			return err
		}
		return u.Lock(ctx, b.lockRef())
	})
	if err == nil {
		t.Fatal("a unit took locks in two separate calls")
	}
}

func TestLockingAMissingRowIsNotFound(t *testing.T) {
	f := newFixture(t) // institution never created
	err := f.app.RunUnit(context.Background(), func(ctx context.Context, u *applier.Unit) error {
		return u.Lock(ctx, f.lockRef())
	})
	if !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("got %v, want NOT_FOUND", err)
	}
}
