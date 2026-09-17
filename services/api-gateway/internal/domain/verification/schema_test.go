package verification_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests exercise the database's own rules, not the Go code's. Each
// constraint exists because the application could get something wrong, and the
// schema is the last place that mistake can be stopped before it becomes a
// stored fact.

func pool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		dsn = os.Getenv("POSTGRES_DSN")
	}
	if dsn == "" || dsn == "postgres://dummy" {
		t.Skip("Skipping schema test: set APP_DSN to the ukyc_app connection string")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		t.Skipf("Skipping schema test: PostgreSQL is not reachable: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

type fixture struct {
	pool      *pgxpool.Pool
	tenantID  uuid.UUID
	instID    uuid.UUID
	sessionID uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	p := pool(t)
	ctx := context.Background()

	f := &fixture{
		pool:      p,
		tenantID:  uuid.Must(uuid.NewV7()),
		instID:    uuid.Must(uuid.NewV7()),
		sessionID: uuid.Must(uuid.NewV7()),
	}

	mustExec(t, p, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','schema test')`, f.tenantID)
	mustExec(t, p, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Test Bank','ACTIVE','dev')`, f.instID, f.tenantID, "LEI-"+f.instID.String())
	mustExec(t, p, `INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype,
		state, check_plan_version, created_by, expires_at)
		VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL','DOCUMENT_PENDING','plan-v1','prin_test', now() + interval '1 day')`,
		f.sessionID, f.tenantID, f.instID)
	_ = ctx
	return f
}

func mustExec(t *testing.T, p *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := p.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec: %v\n%s", err, sql)
	}
}

// check inserts a first attempt against a subject of its own, so independent
// calls never collide on the attempt key.
func (f *fixture) check(t *testing.T, attempt int, supersedes *uuid.UUID) uuid.UUID {
	t.Helper()
	return f.checkFor(t, "ovd_"+uuid.NewString(), attempt, supersedes)
}

// checkFor inserts an attempt against a named subject, for tests about the
// attempt sequence of one subject.
func (f *fixture) checkFor(t *testing.T, subject string, attempt int, supersedes *uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	mustExec(t, f.pool, `INSERT INTO verification_checks (check_id, tenant_id, session_id, check_type, subject_ref,
		attempt_no, attempt_cap, supersedes_check_id, state, provider_id)
		VALUES ($1,$2,$3,'DOCUMENT_SOURCE_SIGNATURE',$4,$5,3,$6,'COMPLETED','standin-docs')`,
		id, f.tenantID, f.sessionID, subject, attempt, supersedes)
	return id
}

// evidenceRow is a complete, valid evidence insert that tests mutate.
type evidenceRow map[string]any

func (f *fixture) evidence(checkID *uuid.UUID) evidenceRow {
	return evidenceRow{
		"evidence_id":              uuid.Must(uuid.NewV7()),
		"tenant_id":                f.tenantID,
		"institution_id":           f.instID,
		"session_id":               f.sessionID,
		"check_id":                 checkID,
		"evidence_type":            "DOCUMENT_SOURCE_SIGNATURE",
		"context":                  "INITIAL_KYC",
		"result":                   "PASS",
		"provider_id":              "standin-docs",
		"provider_version":         "1.0.0",
		"provider_class":           "STAND_IN",
		"thresholds_version":       "thr-v1",
		"input_digest":             make([]byte, 32),
		"input_digest_key_version": 1,
		"observed_at":              time.Now().Add(-time.Minute),
		"valid_until":              time.Now().Add(24 * time.Hour),
		"state":                    "ACTIVE",
	}
}

func (f *fixture) insertEvidence(row evidenceRow) error {
	cols := make([]string, 0, len(row))
	placeholders := make([]string, 0, len(row))
	args := make([]any, 0, len(row))
	for col, v := range row {
		cols = append(cols, col)
		args = append(args, v)
		placeholders = append(placeholders, "$"+itoa(len(args)))
	}
	_, err := f.pool.Exec(context.Background(),
		"INSERT INTO evidence ("+strings.Join(cols, ",")+") VALUES ("+strings.Join(placeholders, ",")+")", args...)
	return err
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

// ---------------------------------------------------------------- evidence

func TestEvidenceWithoutProvenanceIsRejectedAtInsert(t *testing.T) {
	// A finding whose origin cannot be named is not evidence. A stand-in result
	// indistinguishable from a real one is how test data reaches a decision.
	f := newFixture(t)

	for _, field := range []string{"provider_id", "provider_version", "provider_class", "thresholds_version", "input_digest"} {
		t.Run("missing "+field, func(t *testing.T) {
			row := f.evidence(ptr(f.check(t, 1, nil)))
			delete(row, field)
			if err := f.insertEvidence(row); err == nil {
				t.Fatalf("evidence without %s was accepted", field)
			}
		})
		t.Run("empty "+field, func(t *testing.T) {
			row := f.evidence(ptr(f.check(t, 1, nil)))
			if field == "input_digest" {
				row[field] = []byte{}
			} else {
				row[field] = ""
			}
			if err := f.insertEvidence(row); err == nil {
				t.Fatalf("evidence with an empty %s was accepted", field)
			}
		})
	}
}

func TestProviderClassIsAClosedSet(t *testing.T) {
	f := newFixture(t)
	row := f.evidence(ptr(f.check(t, 1, nil)))
	row["provider_class"] = "PROBABLY_FINE"
	if err := f.insertEvidence(row); err == nil {
		t.Fatal("an unknown provider class was accepted")
	}
}

func TestMLEvidenceMustNameItsModelAndWeights(t *testing.T) {
	// Without the model and weights digest, a later model recall has no way to
	// find the decisions it affected.
	f := newFixture(t)

	for _, typ := range []string{"LIVENESS", "IDENTITY_MATCH", "HOLDER_MATCH"} {
		t.Run(typ, func(t *testing.T) {
			row := f.evidence(ptr(f.check(t, 1, nil)))
			row["evidence_type"] = typ
			if err := f.insertEvidence(row); err == nil {
				t.Fatalf("%s evidence with no model provenance was accepted", typ)
			}

			row = f.evidence(ptr(f.check(t, 1, nil)))
			row["evidence_type"] = typ
			row["model_id"] = "standin-liveness"
			row["model_version"] = "0.1.0"
			row["weights_digest"] = "sha256:0000"
			if err := f.insertEvidence(row); err != nil {
				t.Fatalf("%s evidence with full provenance was refused: %v", typ, err)
			}
		})
	}
}

func TestTheInputDigestMustBeAFullDigest(t *testing.T) {
	f := newFixture(t)
	row := f.evidence(ptr(f.check(t, 1, nil)))
	row["input_digest"] = []byte("short")
	if err := f.insertEvidence(row); err == nil {
		t.Fatal("a truncated input digest was accepted")
	}
}

func TestUnknownIsAStoredResultAndNothingElseIs(t *testing.T) {
	f := newFixture(t)

	row := f.evidence(ptr(f.check(t, 1, nil)))
	row["result"] = "UNKNOWN"
	if err := f.insertEvidence(row); err != nil {
		t.Fatalf("UNKNOWN evidence was refused: %v", err)
	}

	for _, bad := range []string{"MAYBE", "PARTIAL", "", "0"} {
		row := f.evidence(ptr(f.check(t, 1, nil)))
		row["result"] = bad
		if err := f.insertEvidence(row); err == nil {
			t.Errorf("result %q was accepted", bad)
		}
	}
}

func TestAnEvidenceFindingCannotBeEdited(t *testing.T) {
	// Only the status projection may move. Editing a finding would rewrite what
	// the system believed when it decided.
	f := newFixture(t)
	row := f.evidence(ptr(f.check(t, 1, nil)))
	if err := f.insertEvidence(row); err != nil {
		t.Fatalf("insert: %v", err)
	}
	id := row["evidence_id"]

	for column, value := range map[string]any{
		"result":             "FAIL",
		"provider_class":     "VALIDATED",
		"reason_codes":       []string{"FORGED"},
		"valid_until":        time.Now().Add(365 * 24 * time.Hour),
		"thresholds_version": "thr-v2",
	} {
		t.Run(column, func(t *testing.T) {
			_, err := f.pool.Exec(context.Background(),
				"UPDATE evidence SET "+column+" = $1 WHERE evidence_id = $2", value, id)
			if err == nil {
				t.Fatalf("evidence.%s was edited after insert", column)
			}
		})
	}

	// And the status can still move, or the state machine could not run.
	if _, err := f.pool.Exec(context.Background(),
		`UPDATE evidence SET state = 'SUPERSEDED', version = version + 1 WHERE evidence_id = $1`, id); err != nil {
		t.Fatalf("the status projection could not change: %v", err)
	}
}

func TestConsumedEvidenceMustNameItsConsumer(t *testing.T) {
	f := newFixture(t)
	row := f.evidence(ptr(f.check(t, 1, nil)))
	row["state"] = "CONSUMED"
	if err := f.insertEvidence(row); err == nil {
		t.Fatal("consumed evidence with no consumer was accepted")
	}

	row = f.evidence(ptr(f.check(t, 1, nil)))
	row["consumed_by"] = uuid.Must(uuid.NewV7())
	if err := f.insertEvidence(row); err == nil {
		t.Fatal("active evidence naming a consumer was accepted")
	}
}

func TestEvidenceCanBeConsumedOnlyOnce(t *testing.T) {
	// Two decisions resting on one piece of single-use evidence is an integrity
	// failure. The state machine prevents it; this makes it impossible even if
	// the state machine were bypassed.
	f := newFixture(t)
	row := f.evidence(ptr(f.check(t, 1, nil)))
	if err := f.insertEvidence(row); err != nil {
		t.Fatalf("insert: %v", err)
	}
	id := row["evidence_id"]

	insert := `INSERT INTO evidence_status_events (status_event_id, evidence_id, tenant_id, status, consumed_by, actor_id)
		VALUES ($1,$2,$3,'CONSUMED',$4,'svc_orchestrator')`

	if _, err := f.pool.Exec(context.Background(), insert,
		uuid.Must(uuid.NewV7()), id, f.tenantID, uuid.Must(uuid.NewV7())); err != nil {
		t.Fatalf("first consumption: %v", err)
	}
	if _, err := f.pool.Exec(context.Background(), insert,
		uuid.Must(uuid.NewV7()), id, f.tenantID, uuid.Must(uuid.NewV7())); err == nil {
		t.Fatal("the same evidence was consumed twice")
	}
}

func TestEvidenceStatusHistoryIsAppendOnly(t *testing.T) {
	f := newFixture(t)
	row := f.evidence(ptr(f.check(t, 1, nil)))
	if err := f.insertEvidence(row); err != nil {
		t.Fatalf("insert: %v", err)
	}
	mustExec(t, f.pool, `INSERT INTO evidence_status_events (status_event_id, evidence_id, tenant_id, status, actor_id)
		VALUES ($1,$2,$3,'ACTIVE','svc_worker')`, uuid.Must(uuid.NewV7()), row["evidence_id"], f.tenantID)

	for _, stmt := range []string{
		`UPDATE evidence_status_events SET status = 'INVALIDATED' WHERE evidence_id = $1`,
		`DELETE FROM evidence_status_events WHERE evidence_id = $1`,
	} {
		if _, err := f.pool.Exec(context.Background(), stmt, row["evidence_id"]); err == nil {
			t.Errorf("the runtime role was allowed to run: %s", stmt)
		}
	}
}

func TestOneEvidenceRecordPerCheck(t *testing.T) {
	// A COMPLETED check produces exactly one finding.
	f := newFixture(t)
	checkID := f.check(t, 1, nil)

	if err := f.insertEvidence(f.evidence(&checkID)); err != nil {
		t.Fatalf("first evidence: %v", err)
	}
	if err := f.insertEvidence(f.evidence(&checkID)); err == nil {
		t.Fatal("a check produced two evidence records")
	}
}

func TestOneExhaustionRecordPerSessionAndType(t *testing.T) {
	// The record the core writes when every attempt has failed has no check,
	// so its uniqueness comes from the session and type instead.
	f := newFixture(t)

	exhausted := f.evidence(nil)
	exhausted["result"] = "UNKNOWN"
	exhausted["reason_codes"] = []string{"PROVIDER_UNAVAILABLE"}
	if err := f.insertEvidence(exhausted); err != nil {
		t.Fatalf("exhaustion record: %v", err)
	}

	again := f.evidence(nil)
	again["result"] = "UNKNOWN"
	if err := f.insertEvidence(again); err == nil {
		t.Fatal("a second exhaustion record for the same session and type was accepted")
	}
}

// ---------------------------------------------------------------- checks

func TestAnAttemptCannotBeScheduledTwice(t *testing.T) {
	f := newFixture(t)
	f.checkFor(t, "ovd_01", 1, nil)

	_, err := f.pool.Exec(context.Background(), `INSERT INTO verification_checks (check_id, tenant_id, session_id,
		check_type, subject_ref, attempt_no, attempt_cap, state, provider_id)
		VALUES ($1,$2,$3,'DOCUMENT_SOURCE_SIGNATURE','ovd_01',1,3,'REQUESTED','standin-docs')`,
		uuid.Must(uuid.NewV7()), f.tenantID, f.sessionID)
	if err == nil {
		t.Fatal("the same attempt number was scheduled twice")
	}
}

func TestRetriesMustPointAtTheAttemptTheyFollow(t *testing.T) {
	f := newFixture(t)
	first := f.checkFor(t, "ovd_retry", 1, nil)

	cases := map[string]struct {
		attempt    int
		supersedes *uuid.UUID
	}{
		"a retry with nothing to supersede": {attempt: 2, supersedes: nil},
		"a first attempt superseding one":   {attempt: 1, supersedes: &first},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := f.pool.Exec(context.Background(), `INSERT INTO verification_checks (check_id, tenant_id,
				session_id, check_type, subject_ref, attempt_no, attempt_cap, supersedes_check_id, state, provider_id)
				VALUES ($1,$2,$3,'LIVENESS',$4,$5,3,$6,'REQUESTED','standin-liveness')`,
				uuid.Must(uuid.NewV7()), f.tenantID, f.sessionID, "cap_"+name, tc.attempt, tc.supersedes)
			if err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}

	// And a correct retry is accepted.
	f.checkFor(t, "ovd_retry", 2, &first)
}

func TestAnAttemptBeyondTheCapIsRefused(t *testing.T) {
	f := newFixture(t)
	first := f.checkFor(t, "ovd_01", 1, nil)
	second := f.checkFor(t, "ovd_01", 2, &first)
	third := f.checkFor(t, "ovd_01", 3, &second)

	_, err := f.pool.Exec(context.Background(), `INSERT INTO verification_checks (check_id, tenant_id, session_id,
		check_type, subject_ref, attempt_no, attempt_cap, supersedes_check_id, state, provider_id)
		VALUES ($1,$2,$3,'DOCUMENT_SOURCE_SIGNATURE','ovd_01',4,3,$4,'REQUESTED','standin-docs')`,
		uuid.Must(uuid.NewV7()), f.tenantID, f.sessionID, third)
	if err == nil {
		t.Fatal("a fourth attempt was scheduled against a cap of three")
	}
}

// ---------------------------------------------------------------- sessions

func TestASessionSubtypeMustBelongToItsType(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct{ typ, subtype string }{
		{"ONBOARDING_FULL", "CLAIMS"},
		{"ONBOARDING_REUSE", "INITIAL"},
		{"ONBOARDING_FULL", "WHATEVER"},
	} {
		_, err := f.pool.Exec(context.Background(), `INSERT INTO verification_sessions (session_id, tenant_id,
			institution_id, session_type, subtype, state, check_plan_version, created_by, expires_at)
			VALUES ($1,$2,$3,$4,$5,'CREATED','plan-v1','prin_test', now() + interval '1 day')`,
			uuid.Must(uuid.NewV7()), f.tenantID, f.instID, tc.typ, tc.subtype)
		if err == nil {
			t.Errorf("a %s session with subtype %s was accepted", tc.typ, tc.subtype)
		}
	}
}

func TestAnUnknownSessionStateIsRefusedByTheDatabase(t *testing.T) {
	f := newFixture(t)
	if _, err := f.pool.Exec(context.Background(),
		`UPDATE verification_sessions SET state = 'APPROVED_ISH' WHERE session_id = $1`, f.sessionID); err == nil {
		t.Fatal("a state outside the machine was written")
	}
}

func TestSessionsChecksAndEvidenceCannotBeDeleted(t *testing.T) {
	f := newFixture(t)
	checkID := f.check(t, 1, nil)
	row := f.evidence(&checkID)
	if err := f.insertEvidence(row); err != nil {
		t.Fatalf("insert evidence: %v", err)
	}

	for _, stmt := range []struct {
		sql string
		arg any
	}{
		{`DELETE FROM evidence WHERE evidence_id = $1`, row["evidence_id"]},
		{`DELETE FROM verification_checks WHERE check_id = $1`, checkID},
		{`DELETE FROM verification_sessions WHERE session_id = $1`, f.sessionID},
	} {
		if _, err := f.pool.Exec(context.Background(), stmt.sql, stmt.arg); err == nil {
			t.Errorf("the runtime role was allowed to run: %s", stmt.sql)
		}
	}
}

func ptr[T any](v T) *T { return &v }
