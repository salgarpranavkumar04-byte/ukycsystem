package applier_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// These tests run against a real PostgreSQL. The applier's whole subject matter
// is what the database does under concurrency and rollback, so a fake would
// only test the fake.

func pool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping applier test: set APP_DSN to the ukyc_app connection string")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		t.Skipf("Skipping applier test: PostgreSQL is not reachable: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

func keys(t *testing.T) applier.Keys {
	t.Helper()
	k, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent:   []byte("test-event-key-0123456789abcdefgh"),
		digest.PurposeAudit:   []byte("test-audit-key-0123456789abcdefgh"),
		digest.PurposeIndex:   []byte("test-index-key-0123456789abcdefgh"),
		digest.PurposeScoring: []byte("test-scoring-key-0123456789abcdefg"),
	})
	if err != nil {
		t.Fatalf("digest.NewKeyring: %v", err)
	}
	return k
}

// fixture is one tenant with one institution, isolated from every other test.
// Rows are never removed: the tables under test are append-only by design, and
// a per-test tenant gives each one its own audit chain anyway.
type fixture struct {
	pool     *pgxpool.Pool
	app      *applier.Applier
	tenantID uuid.UUID
	instID   uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	p := pool(t)
	app, err := applier.New(p, keys(t))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}

	f := &fixture{pool: p, app: app, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7())}

	ctx := context.Background()
	_, err = p.Exec(ctx,
		`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE',$2)`,
		f.tenantID, "applier test "+f.tenantID.String()[:8])
	if err != nil {
		t.Fatalf("insert tenant: %v", err)
	}
	return f
}

func (f *fixture) command(trigger fsm.Trigger) applier.Command {
	return applier.Command{
		Trigger:   trigger,
		Actor:     applier.Actor{Kind: fsm.ActorGovernance, ID: "prin_test"},
		CommandID: uuid.NewString(),
		RequestID: "req_" + uuid.NewString()[:8],
	}
}

// create registers the institution through the creation transition.
func (f *fixture) create(t *testing.T) applier.Result[institution.State] {
	t.Helper()

	res, err := applier.Create(context.Background(), f.app, applier.Creation[institution.State]{
		Machine:       institution.Machine,
		Table:         "institutions",
		IDColumn:      "institution_id",
		ID:            f.instID,
		TenantID:      f.tenantID,
		InstitutionID: &f.instID,
		Command:       f.command(institution.TriggerRegister),
		Insert: func(ctx context.Context, tx pgx.Tx, state institution.State) error {
			_, err := tx.Exec(ctx,
				`INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
				 VALUES ($1,$2,$3,$4,$5,'dev')`,
				f.instID, f.tenantID, "LEI-"+f.instID.String(), "Test Bank", string(state))
			return err
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return res
}

// advance moves the institution one step, failing the test if it cannot.
func (f *fixture) advance(t *testing.T, trigger fsm.Trigger) applier.Result[institution.State] {
	t.Helper()
	res, err := applier.Apply(context.Background(), f.app, f.change(trigger))
	if err != nil {
		t.Fatalf("Apply(%s): %v", trigger, err)
	}
	return res
}

func (f *fixture) change(trigger fsm.Trigger) applier.Change[institution.State] {
	return applier.Change[institution.State]{
		Machine:       institution.Machine,
		Table:         "institutions",
		IDColumn:      "institution_id",
		ID:            f.instID,
		TenantID:      f.tenantID,
		InstitutionID: &f.instID,
		Command:       f.command(trigger),
	}
}

func (f *fixture) state(t *testing.T) (institution.State, int) {
	t.Helper()
	var (
		s institution.State
		v int
	)
	err := f.pool.QueryRow(context.Background(),
		`SELECT state, version FROM institutions WHERE institution_id = $1`, f.instID).Scan(&s, &v)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	return s, v
}

// chain reads the tenant's audit records back as verifiable links.
func (f *fixture) chain(t *testing.T) []audit.Link {
	t.Helper()

	rows, err := f.pool.Query(context.Background(), `
		SELECT seq, audit_id, event_id, audit_type, actor_type, actor_id,
		       target_type, target_id, outcome, reason_codes, policy_version,
		       model_versions, thresholds_version, request_id, correlation_id,
		       payload_hmac, audit_key_version, prev_hash, record_hash, occurred_at
		  FROM audit_records WHERE tenant_id = $1 ORDER BY seq`, f.tenantID)
	if err != nil {
		t.Fatalf("read audit records: %v", err)
	}
	defer rows.Close()

	var links []audit.Link
	for rows.Next() {
		var (
			l                                 audit.Link
			auditID                           uuid.UUID
			eventID                           *uuid.UUID
			targetType, targetID              *string
			policyVersion, thresholdsVersion  *string
			requestID, correlationID          *string
			reasonCodes, modelVersions        []string
			outcome                           string
			occurredAt                        time.Time
			auditType, actorType, actorID     string
			payloadHMAC, prevHash, recordHash []byte
			auditKeyVersion                   int
		)
		if err := rows.Scan(&l.Seq, &auditID, &eventID, &auditType, &actorType, &actorID,
			&targetType, &targetID, &outcome, &reasonCodes, &policyVersion,
			&modelVersions, &thresholdsVersion, &requestID, &correlationID,
			&payloadHMAC, &auditKeyVersion, &prevHash, &recordHash, &occurredAt); err != nil {
			t.Fatalf("scan audit record: %v", err)
		}

		l.PrevHash, l.RecordHash = prevHash, recordHash
		l.Record = audit.Record{
			TenantID:          f.tenantID.String(),
			AuditID:           auditID.String(),
			AuditType:         auditType,
			ActorType:         actorType,
			ActorID:           actorID,
			Outcome:           audit.Outcome(outcome),
			ReasonCodes:       reasonCodes,
			ModelVersions:     modelVersions,
			PayloadHMAC:       payloadHMAC,
			AuditKeyVersion:   auditKeyVersion,
			OccurredAt:        occurredAt,
			TargetType:        deref(targetType),
			TargetID:          deref(targetID),
			PolicyVersion:     deref(policyVersion),
			ThresholdsVersion: deref(thresholdsVersion),
			RequestID:         deref(requestID),
			CorrelationID:     deref(correlationID),
		}
		if eventID != nil {
			l.Record.EventID = eventID.String()
		}
		links = append(links, l)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate audit records: %v", err)
	}
	return links
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// --------------------------------------------------------------- happy path

func TestCreateWritesRowEventAndAuditTogether(t *testing.T) {
	f := newFixture(t)
	res := f.create(t)

	if res.To != institution.StateRegistered || res.Version != 1 {
		t.Fatalf("got %s v%d, want REGISTERED v1", res.To, res.Version)
	}
	if res.AuditSeq != 1 {
		t.Fatalf("first audit record is seq %d, want 1", res.AuditSeq)
	}

	if got, v := f.state(t); got != institution.StateRegistered || v != 1 {
		t.Fatalf("stored state is %s v%d, want REGISTERED v1", got, v)
	}

	var eventType string
	var aggVersion int
	err := f.pool.QueryRow(context.Background(),
		`SELECT event_type, aggregate_version FROM domain_events WHERE event_id = $1`,
		res.EventID).Scan(&eventType, &aggVersion)
	if err != nil {
		t.Fatalf("read domain event: %v", err)
	}
	if eventType != "InstitutionRegistered" || aggVersion != 1 {
		t.Fatalf("event is %s at v%d, want InstitutionRegistered at v1", eventType, aggVersion)
	}
}

func TestTransitionAdvancesStateVersionAndChain(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	f.advance(t, institution.TriggerSubmitProof)
	res := f.advance(t, institution.TriggerApprove)

	if res.From != institution.StatePendingVerification || res.To != institution.StateActive {
		t.Fatalf("got %s -> %s, want PENDING_VERIFICATION -> ACTIVE", res.From, res.To)
	}
	if res.Version != 3 {
		t.Fatalf("version is %d after three transitions, want 3", res.Version)
	}
	if res.AuditSeq != 3 {
		t.Fatalf("audit seq is %d, want 3", res.AuditSeq)
	}

	if err := audit.VerifyChain(audit.Genesis(), f.chain(t)); err != nil {
		t.Fatalf("the chain this test just wrote does not verify: %v", err)
	}
}

func TestExtraColumnsAreWrittenInTheSameUpdate(t *testing.T) {
	// §30.1 records activated_at alongside the state change, not after it.
	f := newFixture(t)
	f.create(t)
	f.advance(t, institution.TriggerSubmitProof)

	c := f.change(institution.TriggerApprove)
	c.Columns = map[string]any{"activated_at": time.Now().UTC()}
	if _, err := applier.Apply(context.Background(), f.app, c); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var activatedAt *time.Time
	if err := f.pool.QueryRow(context.Background(),
		`SELECT activated_at FROM institutions WHERE institution_id = $1`, f.instID).Scan(&activatedAt); err != nil {
		t.Fatalf("read activated_at: %v", err)
	}
	if activatedAt == nil {
		t.Fatal("activated_at was not set by the transition")
	}
}

// --------------------------------------------------------------- legality

func TestIllegalTransitionIsRejected(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	// approve is legal only from PENDING_VERIFICATION.
	_, err := applier.Apply(context.Background(), f.app, f.change(institution.TriggerApprove))
	if !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("got %v, want ILLEGAL_TRANSITION", err)
	}
	if _, v := f.state(t); v != 1 {
		t.Fatalf("a rejected transition changed the version to %d", v)
	}
}

func TestTerminalStateCannotBeLeft(t *testing.T) {
	f := newFixture(t)
	f.create(t)
	f.advance(t, institution.TriggerSubmitProof)
	f.advance(t, institution.TriggerReject)

	_, err := applier.Apply(context.Background(), f.app, f.change(institution.TriggerApprove))
	if !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("got %v, want ILLEGAL_TRANSITION out of a terminal state", err)
	}
}

func TestActorKindIsEnforced(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	c := f.change(institution.TriggerSubmitProof)
	c.Command.Actor = applier.Actor{Kind: fsm.ActorHolder, ID: "holder_session:abc123"}

	_, err := applier.Apply(context.Background(), f.app, c)
	if !fsm.IsCode(err, fsm.CodeForbidden) {
		t.Fatalf("got %v, want FORBIDDEN", err)
	}
	if _, v := f.state(t); v != 1 {
		t.Fatal("a forbidden transition still changed the aggregate")
	}
}

func TestGuardRejectionRollsBackAndNamesTheRule(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	c := f.change(institution.TriggerSubmitProof)
	c.Guard = func(context.Context, pgx.Tx, applier.Snapshot[institution.State]) error {
		return fsm.PreconditionFailed("PROOF_OF_POSSESSION_INVALID", "the registry nonce was already used")
	}

	_, err := applier.Apply(context.Background(), f.app, c)
	if !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("got %v, want PRECONDITION_FAILED", err)
	}
	var kernelErr *fsm.Error
	if !errors.As(err, &kernelErr) || kernelErr.Reason != "PROOF_OF_POSSESSION_INVALID" {
		t.Fatalf("the failure does not name the guard that refused: %v", err)
	}
	if _, v := f.state(t); v != 1 {
		t.Fatal("a guard rejection still changed the aggregate")
	}
}

func TestUnknownAggregateAndForeignTenantAreBothNotFound(t *testing.T) {
	// A caller must not be able to tell "no such institution" from "not yours".
	f := newFixture(t)
	f.create(t)

	missing := f.change(institution.TriggerSubmitProof)
	missing.ID = uuid.Must(uuid.NewV7())
	_, errMissing := applier.Apply(context.Background(), f.app, missing)

	foreign := f.change(institution.TriggerSubmitProof)
	foreign.TenantID = uuid.Must(uuid.NewV7())
	_, errForeign := applier.Apply(context.Background(), f.app, foreign)

	if !fsm.IsCode(errMissing, fsm.CodeNotFound) || !fsm.IsCode(errForeign, fsm.CodeNotFound) {
		t.Fatalf("want NOT_FOUND for both; got %v and %v", errMissing, errForeign)
	}
}

// --------------------------------------------------------------- idempotency

// T-SM-06 (F14): a replayed command applies once and returns the original result.
func TestReplayedCommandDoesNotApplyTwice(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	c := f.change(institution.TriggerSubmitProof)
	first, err := applier.Apply(context.Background(), f.app, c)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}

	// The same command id: a retried request, not a second decision.
	second, err := applier.Apply(context.Background(), f.app, c)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}

	if !second.Replayed {
		t.Fatal("the replay was not reported as one")
	}
	if second.From != first.From || second.To != first.To || second.Version != first.Version {
		t.Fatalf("replay returned %s->%s v%d, want the original %s->%s v%d",
			second.From, second.To, second.Version, first.From, first.To, first.Version)
	}
	if second.EventID != first.EventID || second.AuditSeq != first.AuditSeq {
		t.Fatal("the replay produced a second event or audit record")
	}
	if _, v := f.state(t); v != 2 {
		t.Fatalf("version is %d after a command and its replay, want 2", v)
	}
}

func TestConcurrentReplaysOfOneCommandApplyItOnce(t *testing.T) {
	// The pre-check cannot see a transaction that has not committed, so the
	// unique constraint is what actually enforces this.
	f := newFixture(t)
	f.create(t)

	c := f.change(institution.TriggerSubmitProof)

	const racers = 8
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []applier.Result[institution.State]
		errs    []error
	)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := applier.Apply(context.Background(), f.app, c)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			results = append(results, res)
		}()
	}
	wg.Wait()

	if len(errs) > 0 {
		t.Fatalf("replaying one command concurrently produced errors: %v", errs)
	}
	for _, r := range results {
		if r.EventID != results[0].EventID {
			t.Fatal("concurrent replays produced more than one event")
		}
	}
	if _, v := f.state(t); v != 2 {
		t.Fatalf("version is %d, want 2: the command was applied more than once", v)
	}
}

// --------------------------------------------------------------- concurrency

// T-SM-05 (F13): two transitions on one aggregate — one wins, the loser gets a
// retryable CONFLICT rather than a lost update.
func TestConcurrentTransitionsProduceExactlyOneWinner(t *testing.T) {
	f := newFixture(t)
	f.create(t)
	f.advance(t, institution.TriggerSubmitProof)

	// Distinct commands, all legal from PENDING_VERIFICATION, racing on one row.
	const racers = 10
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		winners   int
		conflicts int
		other     []error
	)
	start := make(chan struct{})

	for i := range racers {
		trigger := institution.TriggerApprove
		if i%2 == 1 {
			trigger = institution.TriggerReject
		}
		c := f.change(trigger)

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := applier.Apply(context.Background(), f.app, c)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				winners++
			case fsm.IsCode(err, fsm.CodeConflict), fsm.IsCode(err, fsm.CodeIllegalTransition):
				// CONFLICT: lost the version race. ILLEGAL_TRANSITION: read the
				// row after the winner committed, so the trigger no longer
				// applies. Both are correct refusals.
				conflicts++
			default:
				other = append(other, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if len(other) > 0 {
		t.Fatalf("unexpected failures: %v", other)
	}
	if winners != 1 {
		t.Fatalf("%d transitions succeeded, want exactly 1", winners)
	}
	if conflicts != racers-1 {
		t.Fatalf("%d losers, want %d", conflicts, racers-1)
	}

	if _, v := f.state(t); v != 3 {
		t.Fatalf("version is %d after one winning transition, want 3: an update was lost", v)
	}

	links := f.chain(t)
	if len(links) != 3 {
		t.Fatalf("%d audit records, want 3: a losing transition still left a trace", len(links))
	}
	if err := audit.VerifyChain(audit.Genesis(), links); err != nil {
		t.Fatalf("chain does not verify after a concurrent race: %v", err)
	}
}

func TestConflictIsTheOnlyRetryableCode(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	_, err := applier.Apply(context.Background(), f.app, f.change(institution.TriggerApprove))
	var kernelErr *fsm.Error
	if !errors.As(err, &kernelErr) {
		t.Fatalf("want a kernel error, got %v", err)
	}
	if kernelErr.Retryable() {
		t.Fatal("an illegal transition was reported as retryable")
	}
}

// --------------------------------------------------------------- atomicity

func TestFaultBetweenTheStateWriteAndTheAuditRollsBackEverything(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	boom := errors.New("injected fault")
	faulty := f.app.WithHooks(applier.Hooks{
		AfterEvent: func(context.Context) error { return boom },
	})

	c := f.change(institution.TriggerSubmitProof)
	if _, err := applier.Apply(context.Background(), faulty, c); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the injected fault", err)
	}

	if s, v := f.state(t); s != institution.StateRegistered || v != 1 {
		t.Fatalf("state is %s v%d after a rolled-back transition, want REGISTERED v1", s, v)
	}

	var events int
	if err := f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM domain_events WHERE aggregate_id = $1`, f.instID).Scan(&events); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if events != 1 {
		t.Fatalf("%d domain events, want 1: the rolled-back event was committed", events)
	}

	links := f.chain(t)
	if len(links) != 1 {
		t.Fatalf("%d audit records, want 1", len(links))
	}

	// The head must not have advanced past what the chain actually contains.
	var seq int64
	if err := f.pool.QueryRow(context.Background(),
		`SELECT seq FROM audit_chain_heads WHERE tenant_id = $1`, f.tenantID).Scan(&seq); err != nil {
		t.Fatalf("read chain head: %v", err)
	}
	if seq != 1 {
		t.Fatalf("chain head is at seq %d, want 1: the head advanced without a record", seq)
	}

	// And the same command must still be applicable afterwards.
	if _, err := applier.Apply(context.Background(), f.app, c); err != nil {
		t.Fatalf("the command could not be retried after the fault: %v", err)
	}
}

// --------------------------------------------------------------- tamper evidence

func TestChainFromTheDatabaseDetectsTampering(t *testing.T) {
	f := newFixture(t)
	f.create(t)
	f.advance(t, institution.TriggerSubmitProof)
	f.advance(t, institution.TriggerApprove)
	f.advance(t, institution.TriggerSuspend)

	links := f.chain(t)
	if len(links) != 4 {
		t.Fatalf("%d audit records, want 4", len(links))
	}
	if err := audit.VerifyChain(audit.Genesis(), links); err != nil {
		t.Fatalf("untampered chain does not verify: %v", err)
	}

	t.Run("modified row", func(t *testing.T) {
		tampered := append([]audit.Link(nil), links...)
		tampered[1].Record.Outcome = audit.OutcomeDenied
		if err := audit.VerifyChain(audit.Genesis(), tampered); err == nil {
			t.Fatal("a modified audit record verified")
		}
	})

	t.Run("deleted row", func(t *testing.T) {
		spliced := append(append([]audit.Link(nil), links[:1]...), links[2:]...)
		if err := audit.VerifyChain(audit.Genesis(), spliced); err == nil {
			t.Fatal("a chain with a record removed verified")
		}
	})
}

func TestAuditAndEventTablesRefuseMutation(t *testing.T) {
	// Tamper evidence is the second line. The first is that the runtime role
	// cannot rewrite these rows at all.
	f := newFixture(t)
	f.create(t)

	ctx := context.Background()
	for _, stmt := range []string{
		`UPDATE audit_records SET outcome = 'DENIED' WHERE tenant_id = $1`,
		`DELETE FROM audit_records WHERE tenant_id = $1`,
		`UPDATE domain_events SET event_type = 'Forged' WHERE tenant_id = $1`,
		`DELETE FROM domain_events WHERE tenant_id = $1`,
	} {
		if _, err := f.pool.Exec(ctx, stmt, f.tenantID); err == nil {
			t.Fatalf("the runtime role was allowed to run: %s", stmt)
		}
	}
}

// --------------------------------------------------------------- input rules

func TestCommandsWithoutAnIdentityAreRejected(t *testing.T) {
	f := newFixture(t)

	cases := map[string]func(*applier.Change[institution.State]){
		"no command id": func(c *applier.Change[institution.State]) { c.Command.CommandID = "" },
		"no actor id":   func(c *applier.Change[institution.State]) { c.Command.Actor.ID = "" },
		"no actor kind": func(c *applier.Change[institution.State]) { c.Command.Actor.Kind = "" },
		"no trigger":    func(c *applier.Change[institution.State]) { c.Command.Trigger = "" },
		"no machine":    func(c *applier.Change[institution.State]) { c.Machine = nil },
		"bad table":     func(c *applier.Change[institution.State]) { c.Table = "institutions; DROP TABLE tenants" },
		"bad column":    func(c *applier.Change[institution.State]) { c.Columns = map[string]any{"a = 1; --": 1} },
		"reserved payload key": func(c *applier.Change[institution.State]) {
			c.Command.Payload = map[string]any{"from": "elsewhere"}
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := f.change(institution.TriggerSubmitProof)
			mutate(&c)
			if _, err := applier.Apply(context.Background(), f.app, c); err == nil {
				t.Fatalf("Apply accepted a change with %s", name)
			}
		})
	}
}

func TestPayloadIsStoredAndCoveredByTheEventDigest(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	c := f.change(institution.TriggerSubmitProof)
	c.Command.Payload = map[string]any{"nonce_id": "non_01H", "attempt": 1}

	res, err := applier.Apply(context.Background(), f.app, c)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var (
		payload map[string]any
		digest  []byte
		version int
	)
	err = f.pool.QueryRow(context.Background(),
		`SELECT payload, payload_hmac, hmac_key_version FROM domain_events WHERE event_id = $1`,
		res.EventID).Scan(&payload, &digest, &version)
	if err != nil {
		t.Fatalf("read event: %v", err)
	}

	for key, want := range map[string]any{
		"trigger":  string(institution.TriggerSubmitProof),
		"from":     string(institution.StateRegistered),
		"to":       string(institution.StatePendingVerification),
		"nonce_id": "non_01H",
	} {
		if fmt.Sprint(payload[key]) != fmt.Sprint(want) {
			t.Errorf("payload[%q] = %v, want %v", key, payload[key], want)
		}
	}
	if len(digest) != 32 {
		t.Fatalf("payload digest is %d bytes, want 32", len(digest))
	}
	if version != 1 {
		t.Fatalf("hmac key version is %d, want 1", version)
	}
}

func TestTheApplierRefusesToRunWithoutUsableKeys(t *testing.T) {
	f := newFixture(t)

	if _, err := applier.New(f.pool, nil); err == nil {
		t.Fatal("an applier was built with no keys")
	}
	if _, err := applier.New(nil, keys(t)); err == nil {
		t.Fatal("an applier was built with no database")
	}
}

func TestEventAndAuditDigestsUseDifferentKeys(t *testing.T) {
	// One key across both surfaces would let a payload be moved between them
	// without its digest changing.
	k := keys(t)
	e, _, err := k.HMAC(applier.PurposeEvent, []byte(`{"a":1}`))
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	a, _, err := k.HMAC(applier.PurposeAudit, []byte(`{"a":1}`))
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	if string(e) == string(a) {
		t.Fatal("the event and audit digests of the same bytes are identical")
	}
}

func TestStaleVersionIsRejectedAsARetryableConflict(t *testing.T) {
	// The racing test above can be satisfied by the state check alone, because a
	// loser that reads the row after the winner commits sees a state the trigger
	// no longer applies to. This one forces the other case: a transaction that
	// read a version that was still current, and was overtaken before it wrote.
	// Only the version predicate can catch that.
	f := newFixture(t)
	f.create(t)
	f.advance(t, institution.TriggerSubmitProof)

	loaded := make(chan struct{})
	overtaken := make(chan struct{})

	slow := f.change(institution.TriggerApprove)
	slow.Guard = func(context.Context, pgx.Tx, applier.Snapshot[institution.State]) error {
		close(loaded) // this transaction has read version 2
		<-overtaken   // wait until another has moved the row past it
		return nil
	}

	done := make(chan error, 1)
	go func() {
		_, err := applier.Apply(context.Background(), f.app, slow)
		done <- err
	}()

	<-loaded
	f.advance(t, institution.TriggerApprove) // the winner
	close(overtaken)

	err := <-done
	if !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("got %v, want CONFLICT for a write against a stale version", err)
	}

	var kernelErr *fsm.Error
	if !errors.As(err, &kernelErr) || !kernelErr.Retryable() {
		t.Fatalf("a conflict must be reported as retryable: %v", err)
	}
	if _, v := f.state(t); v != 3 {
		t.Fatalf("version is %d, want 3: the overtaken write was not discarded", v)
	}
}

// --------------------------------------------------------------- outbox

func TestTransitionQueuesItsOutboxMessageInTheSameTransaction(t *testing.T) {
	f := newFixture(t)
	withOutbox, err := applier.New(f.pool, keys(t), applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}

	res, err := applier.Create(context.Background(), withOutbox, applier.Creation[institution.State]{
		Machine:  institution.Machine,
		Table:    "institutions",
		IDColumn: "institution_id",
		ID:       f.instID,
		TenantID: f.tenantID,
		Command:  f.command(institution.TriggerRegister),
		Insert: func(ctx context.Context, tx pgx.Tx, state institution.State) error {
			_, err := tx.Exec(ctx,
				`INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
				 VALUES ($1,$2,$3,$4,$5,'dev')`,
				f.instID, f.tenantID, "LEI-"+f.instID.String(), "Test Bank", string(state))
			return err
		},
		ExtraTopics: []string{"trust.governance"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	var topics []string
	rows, err := f.pool.Query(context.Background(),
		`SELECT topic FROM outbox WHERE event_id = $1 ORDER BY topic`, res.EventID)
	if err != nil {
		t.Fatalf("read outbox: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var topic string
		if err := rows.Scan(&topic); err != nil {
			t.Fatalf("scan: %v", err)
		}
		topics = append(topics, topic)
	}

	// The aggregate's own topic is not something a caller has to remember to
	// ask for: a committed state change its consumers never hear about is what
	// the outbox exists to prevent.
	want := []string{"institution", "trust.governance"}
	if len(topics) != len(want) {
		t.Fatalf("queued topics %v, want %v", topics, want)
	}
	for i := range want {
		if topics[i] != want[i] {
			t.Fatalf("queued topics %v, want %v", topics, want)
		}
	}
}

func TestARolledBackTransitionQueuesNothing(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	boom := errors.New("injected fault")
	faulty, err := applier.New(f.pool, keys(t), applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	faulty = faulty.WithHooks(applier.Hooks{
		AfterEvent: func(context.Context) error { return boom },
	})

	if _, err := applier.Apply(context.Background(), faulty, f.change(institution.TriggerSubmitProof)); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the injected fault", err)
	}

	var queued int
	if err := f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM outbox WHERE tenant_id = $1`, f.tenantID).Scan(&queued); err != nil {
		t.Fatalf("count outbox rows: %v", err)
	}
	if queued != 0 {
		t.Fatalf("%d messages queued for a transition that rolled back, want 0", queued)
	}
}

func TestAppliersWithoutAnOutboxQueueNothing(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	var queued int
	if err := f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM outbox WHERE tenant_id = $1`, f.tenantID).Scan(&queued); err != nil {
		t.Fatalf("count outbox rows: %v", err)
	}
	if queued != 0 {
		t.Fatalf("%d messages queued with no outbox configured, want 0", queued)
	}
}

// --------------------------------------------------------------- lock order

func TestRefsSortIntoTheCanonicalLockOrder(t *testing.T) {
	tenantA := uuid.MustParse("00000000-0000-7000-8000-00000000000a")
	tenantB := uuid.MustParse("00000000-0000-7000-8000-00000000000b")
	id1 := uuid.MustParse("00000000-0000-7000-8000-000000000001")
	id2 := uuid.MustParse("00000000-0000-7000-8000-000000000002")

	refs := []applier.Ref{
		{TenantID: tenantB, AggregateType: "institution", ID: id1},
		{TenantID: tenantA, AggregateType: "session", ID: id1},
		{TenantID: tenantA, AggregateType: "institution", ID: id2},
		{TenantID: tenantA, AggregateType: "institution", ID: id1},
	}
	applier.SortRefs(refs)

	want := []applier.Ref{
		{TenantID: tenantA, AggregateType: "institution", ID: id1},
		{TenantID: tenantA, AggregateType: "institution", ID: id2},
		{TenantID: tenantA, AggregateType: "session", ID: id1},
		{TenantID: tenantB, AggregateType: "institution", ID: id1},
	}
	for i := range want {
		if refs[i] != want[i] {
			t.Fatalf("position %d is %+v, want %+v", i, refs[i], want[i])
		}
	}

	// Sorting must be a total order: the same input in any arrangement gives
	// the same result, or two transactions could still disagree.
	shuffled := []applier.Ref{want[3], want[1], want[0], want[2]}
	applier.SortRefs(shuffled)
	for i := range want {
		if shuffled[i] != want[i] {
			t.Fatalf("a differently ordered input sorted differently at %d", i)
		}
	}

	tenants := applier.TenantsInLockOrder(refs)
	if len(tenants) != 2 || tenants[0] != tenantA || tenants[1] != tenantB {
		t.Fatalf("chain heads lock in %v, want ascending tenant order", tenants)
	}
}

func TestSustainedCrossTenantLoadDoesNotDeadlock(t *testing.T) {
	// The lock order — aggregate rows, then the tenant's audit chain head — is
	// only worth stating if it holds under load. A cycle would show up here as
	// SQLSTATE 40P01.
	if testing.Short() {
		t.Skip("skipping deadlock soak in -short mode")
	}

	// institutions.tenant_id is unique, so one institution per tenant. The
	// contention this test needs comes from many workers hitting the same small
	// set of (institution row, chain head) pairs at once.
	const (
		tenants    = 6
		workers    = 8
		iterations = 150
	)

	p := pool(t)
	app, err := applier.New(p, keys(t), applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}

	type target struct {
		tenantID uuid.UUID
		instID   uuid.UUID
	}
	var targets []target

	ctx := context.Background()
	for range tenants {
		tenantID := uuid.Must(uuid.NewV7())
		if _, err := p.Exec(ctx,
			`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE',$2)`,
			tenantID, "soak "+tenantID.String()[:8]); err != nil {
			t.Fatalf("insert tenant: %v", err)
		}

		targets = append(targets, target{tenantID: tenantID, instID: uuid.Must(uuid.NewV7())})
	}

	// Drive each institution to ACTIVE so suspend/reinstate can cycle.
	for _, tg := range targets {
		f := &fixture{pool: p, app: app, tenantID: tg.tenantID, instID: tg.instID}
		f.create(t)
		f.advance(t, institution.TriggerSubmitProof)
		f.advance(t, institution.TriggerApprove)
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		deadlocks []error
		applied   atomic.Int64
	)
	for w := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range iterations {
				tg := targets[(worker+i)%len(targets)]
				trigger := institution.TriggerSuspend
				if i%2 == 1 {
					trigger = institution.TriggerReinstate
				}

				c := applier.Change[institution.State]{
					Machine:  institution.Machine,
					Table:    "institutions",
					IDColumn: "institution_id",
					ID:       tg.instID,
					TenantID: tg.tenantID,
					Command: applier.Command{
						Trigger:   trigger,
						Actor:     applier.Actor{Kind: fsm.ActorGovernance, ID: "prin_soak"},
						CommandID: uuid.NewString(),
					},
				}

				_, err := applier.Apply(ctx, app, c)
				if err == nil {
					applied.Add(1)
					continue
				}
				// Conflicts and illegal transitions are the expected outcome of
				// racing; a deadlock is not.
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == "40P01" {
					mu.Lock()
					deadlocks = append(deadlocks, err)
					mu.Unlock()
				}
			}
		}(w)
	}
	wg.Wait()

	if len(deadlocks) > 0 {
		t.Fatalf("%d deadlocks under sustained cross-tenant load; first: %v", len(deadlocks), deadlocks[0])
	}
	// A soak that deadlocks nothing because it committed nothing proves nothing.
	if got := applied.Load(); got < int64(workers*iterations/10) {
		t.Fatalf("only %d of %d attempts committed; the soak was not exercising the write path",
			got, workers*iterations)
	}
	t.Logf("%d of %d attempts committed under contention", applied.Load(), workers*iterations)

	// Every tenant's chain must still verify after all that contention.
	for _, tg := range targets {
		f := &fixture{pool: p, app: app, tenantID: tg.tenantID, instID: tg.instID}
		if err := audit.VerifyChain(audit.Genesis(), f.chain(t)); err != nil {
			t.Fatalf("tenant %s chain does not verify after the soak: %v", tg.tenantID, err)
		}
	}
}

func TestACommandOvertakenByItsOwnReplayReturnsTheOriginalOutcome(t *testing.T) {
	// The concurrent replay test can only reach this by luck of timing. This
	// forces it: a transaction that has already read the row and resolved its
	// transition, overtaken by another attempt at the *same* command.
	//
	// The overtaken attempt fails — with CONFLICT here, with ILLEGAL_TRANSITION
	// if it had read later, with a unique violation if it had got as far as the
	// event insert. All three mean the command was applied, and the caller must
	// be told the original outcome, not an error.
	f := newFixture(t)
	f.create(t)

	loaded := make(chan struct{})
	overtaken := make(chan struct{})

	cmd := f.command(institution.TriggerSubmitProof)

	slow := f.change(institution.TriggerSubmitProof)
	slow.Command = cmd
	slow.Guard = func(context.Context, pgx.Tx, applier.Snapshot[institution.State]) error {
		close(loaded)
		<-overtaken
		return nil
	}

	type outcome struct {
		res applier.Result[institution.State]
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := applier.Apply(context.Background(), f.app, slow)
		done <- outcome{res, err}
	}()

	<-loaded

	winner := f.change(institution.TriggerSubmitProof)
	winner.Command = cmd // the same command id: this is a replay, not a rival
	first, err := applier.Apply(context.Background(), f.app, winner)
	if err != nil {
		t.Fatalf("the winning attempt failed: %v", err)
	}
	close(overtaken)

	got := <-done
	if got.err != nil {
		t.Fatalf("the overtaken attempt returned %v, want the original outcome", got.err)
	}
	if !got.res.Replayed {
		t.Fatal("the overtaken attempt was not reported as a replay")
	}
	if got.res.EventID != first.EventID || got.res.To != first.To || got.res.Version != first.Version {
		t.Fatalf("replay returned %s v%d (%s), want the original %s v%d (%s)",
			got.res.To, got.res.Version, got.res.EventID,
			first.To, first.Version, first.EventID)
	}

	if _, v := f.state(t); v != 2 {
		t.Fatalf("version is %d, want 2: the command was applied more than once", v)
	}
}

func TestAColumnExpressionIsWrittenByTheDatabase(t *testing.T) {
	f := newFixture(t)
	f.create(t)
	f.advance(t, institution.TriggerSubmitProof)

	c := f.change(institution.TriggerApprove)
	c.Columns = map[string]any{"activated_at": applier.Now}
	if _, err := applier.Apply(context.Background(), f.app, c); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var sameAsTx bool
	if err := f.pool.QueryRow(context.Background(), `
		SELECT activated_at = updated_at FROM institutions WHERE institution_id = $1`, f.instID).Scan(&sameAsTx); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !sameAsTx {
		t.Fatal("activated_at was not the database's transaction time")
	}
}

func TestOnlyANoArgumentFunctionIsAcceptedAsAnExpression(t *testing.T) {
	f := newFixture(t)
	f.create(t)

	for _, expr := range []applier.Expr{
		"now() - interval '1 day'",
		"'2020-01-01'",
		"now(); DROP TABLE tenants; --",
		"(SELECT key_hash FROM api_principals LIMIT 1)",
		"NOW()",
	} {
		c := f.change(institution.TriggerSubmitProof)
		c.Columns = map[string]any{"activated_at": expr}
		if _, err := applier.Apply(context.Background(), f.app, c); err == nil {
			t.Errorf("expression %q was accepted", expr)
		}
	}
}

// An audit record with no domain event behind it takes its time from the
// database, like every other record. It used to be written with Go's zero time:
// year 0001, hashed into the chain, so the chain still verified.
func TestAnAuditEntryIsTimedByTheDatabase(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	entry := applier.AuditEntry{
		TenantID: f.tenantID, AuditType: "TEST_AUDIT_ONLY", Actor: applier.Actor{Kind: fsm.ActorService, ID: "svc_test"},
		Outcome: audit.OutcomeSuccess,
	}
	if err := f.app.Audit(ctx, entry); err != nil {
		t.Fatalf("Audit: %v", err)
	}
	err := f.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		return applier.AuditIn(ctx, u, entry)
	})
	if err != nil {
		t.Fatalf("AuditIn: %v", err)
	}

	var stale int
	if err := f.pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_records
		 WHERE tenant_id = $1 AND audit_type = 'TEST_AUDIT_ONLY'
		   AND occurred_at NOT BETWEEN now() - interval '1 minute' AND now() + interval '1 minute'`,
		f.tenantID).Scan(&stale); err != nil {
		t.Fatalf("read records: %v", err)
	}
	if stale != 0 {
		t.Fatalf("%d audit-only records carry a time that is not the database's", stale)
	}
	if err := audit.VerifyChain(audit.Genesis(), f.chain(t)); err != nil {
		t.Fatalf("chain: %v", err)
	}
}
