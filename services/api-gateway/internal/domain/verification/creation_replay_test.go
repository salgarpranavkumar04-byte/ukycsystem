package verification_test

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Replayed creations, tested on sessions because a session has no natural key.
// On an aggregate that does — an institution is unique per tenant — a different
// constraint would stop the duplicate and hide whether the creation index is
// doing anything.

func sessionCreation(f *fixture, id uuid.UUID, commandID string) applier.Creation[verification.State] {
	return applier.Creation[verification.State]{
		Machine:       verification.Machine,
		Table:         "verification_sessions",
		IDColumn:      "session_id",
		ID:            id,
		TenantID:      f.tenantID,
		InstitutionID: &f.instID,
		Command: applier.Command{
			Trigger:   verification.TriggerCreate,
			Actor:     applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_test"},
			CommandID: commandID,
		},
		Insert: func(ctx context.Context, tx pgx.Tx, state verification.State) error {
			_, err := tx.Exec(ctx, `INSERT INTO verification_sessions (session_id, tenant_id, institution_id,
				session_type, subtype, state, check_plan_version, created_by, expires_at)
				VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL',$4,'plan-v1','prin_test', now() + interval '1 day')`,
				id, f.tenantID, f.instID, string(state))
			return err
		},
	}
}

func (f *fixture) sessionsCreatedBy(t *testing.T, commandID string) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM domain_events
		 WHERE tenant_id = $1 AND aggregate_type = 'verification_session' AND causation_id = $2`,
		f.tenantID, commandID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func TestAReplayedCreationWithAFreshIDIsRecognisedAsAReplay(t *testing.T) {
	// The flaw this guards: a creation proposes a new id on every run, so a
	// replay looked up by (aggregate id, command) never matched and created a
	// second aggregate.
	f := newFixture(t)
	app, err := applier.New(f.pool, keyring(t))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	cmd := uuid.NewString()

	first, err := applier.Create(context.Background(), app, sessionCreation(f, uuid.Must(uuid.NewV7()), cmd))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	second, err := applier.Create(context.Background(), app, sessionCreation(f, uuid.Must(uuid.NewV7()), cmd))
	if err != nil {
		t.Fatalf("replayed Create: %v", err)
	}

	if !second.Replayed {
		t.Fatal("a replayed creation was not recognised")
	}
	if second.AggregateID != first.AggregateID {
		t.Fatalf("the replay reported aggregate %s, the original created %s", second.AggregateID, first.AggregateID)
	}
	if n := f.sessionsCreatedBy(t, cmd); n != 1 {
		t.Fatalf("%d sessions created by one command", n)
	}
}

func TestConcurrentReplaysOfACreationCreateOneAggregate(t *testing.T) {
	// The pre-check cannot see a transaction that has not committed. The index
	// is what stops the race.
	f := newFixture(t)
	app, err := applier.New(f.pool, keyring(t))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	cmd := uuid.NewString()

	const racers = 10
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		ids  = map[uuid.UUID]int{}
		errs []error
	)
	start := make(chan struct{})
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := applier.Create(context.Background(), app, sessionCreation(f, uuid.Must(uuid.NewV7()), cmd))
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			ids[res.AggregateID]++
		}()
	}
	close(start)
	wg.Wait()

	if len(errs) > 0 {
		t.Fatalf("concurrent replays of a creation produced errors: %v", errs[0])
	}
	if len(ids) != 1 {
		t.Fatalf("concurrent replays reported %d different aggregates, want 1", len(ids))
	}
	if n := f.sessionsCreatedBy(t, cmd); n != 1 {
		t.Fatalf("%d sessions created by one command raced %d times", n, racers)
	}
}
