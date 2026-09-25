package idempotency_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/idempotency"
)

func pool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping idempotency test: set APP_DSN to the ukyc_app connection string")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		t.Skipf("Skipping idempotency test: PostgreSQL is not reachable: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

type fixture struct {
	pool  *pgxpool.Pool
	store *idempotency.Store
	key   idempotency.Key
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	p := pool(t)
	store, err := idempotency.New(p, 0)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tenantID := uuid.Must(uuid.NewV7())
	principalID := uuid.Must(uuid.NewV7())

	ctx := context.Background()
	if _, err := p.Exec(ctx,
		`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE',$2)`,
		tenantID, "idem test "+tenantID.String()[:8]); err != nil {
		t.Fatalf("insert tenant: %v", err)
	}

	apiKey, err := auth.GenerateKey("dev")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := p.Exec(ctx, `
		INSERT INTO api_principals (principal_id, tenant_id, label, key_prefix, key_hash, roles, status)
		VALUES ($1,$2,'idem test',$3,$4,'{onboarding}','ACTIVE')`,
		principalID, tenantID, apiKey.Prefix, apiKey.Hash); err != nil {
		t.Fatalf("insert principal: %v", err)
	}

	return &fixture{
		pool:  p,
		store: store,
		key: idempotency.Key{
			TenantID:    tenantID,
			PrincipalID: principalID,
			Route:       "POST /api/v1/verification-sessions",
			Value:       "idem-" + uuid.NewString(),
		},
	}
}

func TestAFirstRequestIsClaimedAndItsResponseReplays(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hash := idempotency.RequestHash("POST", f.key.Route, []byte(`{"a":1}`))

	replay, err := f.store.Begin(ctx, f.key, hash)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if replay != nil {
		t.Fatal("a first request was answered as a replay")
	}

	want := idempotency.Response{Status: 201, Body: []byte(`{"session_id":"vs_1"}`)}
	if err := f.store.Complete(ctx, f.key, want); err != nil {
		t.Fatalf("Complete: %v", err)
	}

	got, err := f.store.Begin(ctx, f.key, hash)
	if err != nil {
		t.Fatalf("Begin on replay: %v", err)
	}
	if got == nil {
		t.Fatal("a completed key did not replay")
	}
	if got.Status != want.Status || !bytes.Equal(got.Body, want.Body) {
		t.Fatalf("replayed %d %s, want %d %s", got.Status, got.Body, want.Status, want.Body)
	}
}

func TestTheSameKeyWithADifferentBodyIsRefused(t *testing.T) {
	// Serving the first request's answer here would tell the client something
	// happened that did not.
	f := newFixture(t)
	ctx := context.Background()

	first := idempotency.RequestHash("POST", f.key.Route, []byte(`{"amount":100}`))
	if _, err := f.store.Begin(ctx, f.key, first); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := f.store.Complete(ctx, f.key, idempotency.Response{Status: 201}); err != nil {
		t.Fatalf("Complete: %v", err)
	}

	second := idempotency.RequestHash("POST", f.key.Route, []byte(`{"amount":9999}`))
	if _, err := f.store.Begin(ctx, f.key, second); !errors.Is(err, idempotency.ErrKeyReused) {
		t.Fatalf("got %v, want ErrKeyReused", err)
	}
}

func TestAKeyReusedWhileTheFirstIsStillRunningIsToldToRetry(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hash := idempotency.RequestHash("POST", f.key.Route, []byte(`{}`))

	if _, err := f.store.Begin(ctx, f.key, hash); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := f.store.Begin(ctx, f.key, hash); !errors.Is(err, idempotency.ErrInProgress) {
		t.Fatalf("got %v, want ErrInProgress", err)
	}
}

func TestConcurrentFirstAttemptsClaimExactlyOnce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hash := idempotency.RequestHash("POST", f.key.Route, []byte(`{}`))

	const racers = 12
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		claimed  int
		inFlight int
		other    []error
	)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replay, err := f.store.Begin(ctx, f.key, hash)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && replay == nil:
				claimed++
			case errors.Is(err, idempotency.ErrInProgress):
				inFlight++
			default:
				other = append(other, err)
			}
		}()
	}
	wg.Wait()

	if len(other) > 0 {
		t.Fatalf("unexpected outcomes: %v", other)
	}
	if claimed != 1 {
		t.Fatalf("%d racers claimed the key, want exactly 1", claimed)
	}
	if inFlight != racers-1 {
		t.Fatalf("%d racers were told to retry, want %d", inFlight, racers-1)
	}
}

func TestAnAbandonedClaimCanBeRetried(t *testing.T) {
	// Without this the client would be locked out until the record expired,
	// for work that never happened.
	f := newFixture(t)
	ctx := context.Background()
	hash := idempotency.RequestHash("POST", f.key.Route, []byte(`{}`))

	if _, err := f.store.Begin(ctx, f.key, hash); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := f.store.Abandon(ctx, f.key); err != nil {
		t.Fatalf("Abandon: %v", err)
	}

	replay, err := f.store.Begin(ctx, f.key, hash)
	if err != nil {
		t.Fatalf("Begin after abandon: %v", err)
	}
	if replay != nil {
		t.Fatal("an abandoned claim replayed instead of executing afresh")
	}
}

func TestAbandonDoesNotTouchACompletedRecord(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hash := idempotency.RequestHash("POST", f.key.Route, []byte(`{}`))

	if _, err := f.store.Begin(ctx, f.key, hash); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := f.store.Complete(ctx, f.key, idempotency.Response{Status: 200, Body: []byte(`{}`)}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if err := f.store.Abandon(ctx, f.key); err != nil {
		t.Fatalf("Abandon: %v", err)
	}

	replay, err := f.store.Begin(ctx, f.key, hash)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if replay == nil {
		t.Fatal("Abandon erased a completed record")
	}
}

func TestCompleteRequiresAClaim(t *testing.T) {
	f := newFixture(t)
	if err := f.store.Complete(context.Background(), f.key, idempotency.Response{Status: 200}); err == nil {
		t.Fatal("Complete succeeded with no claim to complete")
	}
}

func TestKeysAreScopedToTenantPrincipalAndRoute(t *testing.T) {
	// One tenant's key must never collide with another's, and reusing a key on
	// a different route is a different request (§34.1).
	a := newFixture(t)
	b := newFixture(t)
	ctx := context.Background()

	shared := "shared-key-value"
	hash := idempotency.RequestHash("POST", a.key.Route, []byte(`{}`))

	keyA := a.key
	keyA.Value = shared
	if _, err := a.store.Begin(ctx, keyA, hash); err != nil {
		t.Fatalf("Begin A: %v", err)
	}
	if err := a.store.Complete(ctx, keyA, idempotency.Response{Status: 201, Body: []byte(`"A"`)}); err != nil {
		t.Fatalf("Complete A: %v", err)
	}

	// Another tenant, same key value: must execute, not replay A's answer.
	keyB := b.key
	keyB.Value = shared
	keyB.Route = keyA.Route
	replay, err := b.store.Begin(ctx, keyB, hash)
	if err != nil {
		t.Fatalf("Begin B: %v", err)
	}
	if replay != nil {
		t.Fatalf("another tenant's request replayed a response: %s", replay.Body)
	}

	// Same tenant and principal, different route: also a different request.
	keyRoute := keyA
	keyRoute.Route = "POST /api/v1/something-else"
	replay, err = a.store.Begin(ctx, keyRoute, idempotency.RequestHash("POST", keyRoute.Route, []byte(`{}`)))
	if err != nil {
		t.Fatalf("Begin on another route: %v", err)
	}
	if replay != nil {
		t.Fatal("the same key on a different route replayed")
	}
}

func TestRequestHashDistinguishesMethodRouteAndBody(t *testing.T) {
	base := idempotency.RequestHash("POST", "/r", []byte(`{"a":1}`))

	cases := map[string][]byte{
		"different method": idempotency.RequestHash("PUT", "/r", []byte(`{"a":1}`)),
		"different route":  idempotency.RequestHash("POST", "/s", []byte(`{"a":1}`)),
		"different body":   idempotency.RequestHash("POST", "/r", []byte(`{"a":2}`)),
		"empty body":       idempotency.RequestHash("POST", "/r", nil),
	}
	for name, other := range cases {
		if bytes.Equal(base, other) {
			t.Errorf("%s hashed identically to the base request", name)
		}
	}

	// And the same request always hashes the same, or no retry would ever match.
	if !bytes.Equal(base, idempotency.RequestHash("POST", "/r", []byte(`{"a":1}`))) {
		t.Fatal("the same request hashed differently twice")
	}
}

func TestFieldBoundariesInTheRequestHashAreUnambiguous(t *testing.T) {
	// Length prefixing: without it, moving text across a boundary would produce
	// the same digest and a retry would match a different request.
	a := idempotency.RequestHash("POST", "/ab", []byte("c"))
	b := idempotency.RequestHash("POST", "/a", []byte("bc"))
	if bytes.Equal(a, b) {
		t.Fatal("two different requests hashed identically")
	}
}

func TestExpiredRecordsAreSweptAndThenExecuteAfresh(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hash := idempotency.RequestHash("POST", f.key.Route, []byte(`{}`))

	if _, err := f.store.Begin(ctx, f.key, hash); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := f.store.Complete(ctx, f.key, idempotency.Response{Status: 200, Body: []byte(`{}`)}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	// Age the record rather than waiting out a retention window.
	if _, err := f.pool.Exec(ctx, `
		UPDATE idempotency_keys SET expires_at = now() - interval '1 second'
		 WHERE tenant_id = $1 AND idempotency_key = $2`, f.key.TenantID, f.key.Value); err != nil {
		t.Fatalf("age the record: %v", err)
	}

	// Sweeping is bounded per call, and a shared development database may hold
	// a backlog of other runs' expired records, so sweep until there is none.
	var swept int64
	for range 50 {
		n, err := f.store.Sweep(ctx, 1000)
		if err != nil {
			t.Fatalf("Sweep: %v", err)
		}
		swept += n
		if n == 0 {
			break
		}
	}
	if swept == 0 {
		t.Fatal("Sweep removed nothing though a record was past its expiry")
	}

	replay, err := f.store.Begin(ctx, f.key, hash)
	if err != nil {
		t.Fatalf("Begin after sweep: %v", err)
	}
	if replay != nil {
		t.Fatal("a swept record still replayed")
	}
}

func TestUnusableKeysAreRejected(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hash := idempotency.RequestHash("POST", "/r", nil)

	cases := map[string]idempotency.Key{
		"no tenant":    {PrincipalID: f.key.PrincipalID, Route: "/r", Value: "v-12345678"},
		"no principal": {TenantID: f.key.TenantID, Route: "/r", Value: "v-12345678"},
		"no route":     {TenantID: f.key.TenantID, PrincipalID: f.key.PrincipalID, Value: "v-12345678"},
		"no value":     {TenantID: f.key.TenantID, PrincipalID: f.key.PrincipalID, Route: "/r"},
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := f.store.Begin(ctx, key, hash); err == nil {
				t.Fatalf("Begin accepted a key with %s", name)
			}
		})
	}

	if _, err := f.store.Begin(ctx, f.key, nil); err == nil {
		t.Fatal("Begin accepted an empty request hash")
	}
}

func TestNewRejectsAMissingDatabase(t *testing.T) {
	if _, err := idempotency.New(nil, time.Hour); err == nil {
		t.Fatal("New accepted a nil database")
	}
}
