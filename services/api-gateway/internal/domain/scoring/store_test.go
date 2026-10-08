package scoring_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

type storeFixture struct {
	pool     *pgxpool.Pool
	tenantID uuid.UUID
	instID   uuid.UUID
	keys     scoring.Hasher
	app      *applier.Applier
}

func newStoreFixture(t *testing.T) *storeFixture {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping scoring store test: set APP_DSN")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("Skipping: %v", err)
	}

	keys := testKeyring(t, "store")
	app, err := applier.New(pool, keys, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	f := &storeFixture{pool: pool, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7()), keys: keys, app: app}
	f.exec(t, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','scoring test')`, f.tenantID)
	f.exec(t, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Scoring Bank','ACTIVE','dev')`, f.instID, f.tenantID, "LEI-"+f.instID.String())
	return f
}

func (f *storeFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec: %v\n%s", err, sql)
	}
}

func (f *storeFixture) session(t *testing.T) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype,
		state, check_plan_version, created_by, expires_at)
		VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL','SCORING','plan-v1','prin_test', now() + interval '1 day')`,
		id, f.tenantID, f.instID)
	return id
}

func (f *storeFixture) scorer(t *testing.T, engines ...scoring.Engine) *scoring.Scorer {
	t.Helper()
	if len(engines) == 0 {
		engines = []scoring.Engine{scoring.StubV0{}}
	}
	s, err := scoring.NewScorer(f.app, registry(t, engines...), f.keys, "svc_orchestrator", time.Second)
	if err != nil {
		t.Fatalf("NewScorer: %v", err)
	}
	return s
}

// compute scores a gate input for a session.
func (f *storeFixture) compute(t *testing.T, s *scoring.Scorer, session uuid.UUID, g gates.Input, model string) scoring.Computed {
	t.Helper()
	c, err := s.Compute(context.Background(), g, evaluate(t, g), f.instID, session, model)
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	return c
}

func (f *storeFixture) record(t *testing.T, s *scoring.Scorer, session uuid.UUID, c scoring.Computed, supersedes *uuid.UUID) (scoring.Recorded, error) {
	t.Helper()
	return s.Record(context.Background(), scoring.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: session,
		Computed: c, Supersedes: supersedes, CommandID: uuid.NewString(),
	})
}

func (f *storeFixture) load(t *testing.T, id uuid.UUID) scoring.Stored {
	t.Helper()
	s, err := scoring.Load(context.Background(), f.pool, f.tenantID, id)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return s
}

func withEvidence(result verification.Result, typ verification.EvidenceType) gates.Input {
	g := passingGates()
	for i := range g.Evidence {
		g.Evidence[i].ID = uuid.Must(uuid.NewV7())
		if g.Evidence[i].Type == typ {
			g.Evidence[i].Result = result
		}
	}
	return g
}

// §27.8 Version metadata: versions and the keyed input hash are persisted, and
// returned in the audit record.
func TestARecordedResultCarriesItsVersionsIntoStorageAndAudit(t *testing.T) {
	f := newStoreFixture(t)
	s := f.scorer(t)
	session := f.session(t)
	c := f.compute(t, s, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)

	rec, err := f.record(t, s, session, c, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	stored := f.load(t, rec.ScoreResultID)

	if !bytes.Equal(canonical(t, stored.Result), canonical(t, c.Result)) {
		t.Fatalf("stored result differs from the computed one:\nstored   %s\ncomputed %s", canonical(t, stored.Result), canonical(t, c.Result))
	}
	if stored.State != scoring.StateGenerated || stored.InputSchema != scoring.InputSchemaV1 {
		t.Fatalf("state %s, input schema %s", stored.State, stored.InputSchema)
	}
	if !bytes.Equal(stored.InputHash, c.InputHash) || stored.HashKeyVersion != 1 {
		t.Fatal("the stored input hash is not the computed one")
	}
	if want, _, _ := scoring.InputHash(f.keys, c.Input); !bytes.Equal(stored.InputHash, want) {
		t.Fatal("the stored input hash cannot be recomputed from the input")
	}
	if !slices.EqualFunc(stored.Features, c.Input.Features, func(a, b scoring.Feature) bool {
		return a.Name == b.Name && a.ValuePPM == b.ValuePPM && a.ConfidencePPM == b.ConfidencePPM &&
			a.ProviderClass == b.ProviderClass && slices.Equal(a.SourceEvidenceIDs, b.SourceEvidenceIDs)
	}) {
		t.Fatalf("stored features %+v, computed %+v", stored.Features, c.Input.Features)
	}

	var (
		payloadHash                string
		modelVersions, reasonCodes []string
		auditType                  string
	)
	if err := f.pool.QueryRow(context.Background(), `
		SELECT e.payload->>'input_hash', a.model_versions, a.reason_codes, a.audit_type
		  FROM domain_events e JOIN audit_records a ON a.event_id = e.event_id
		 WHERE e.aggregate_id = $1`, rec.ScoreResultID).Scan(&payloadHash, &modelVersions, &reasonCodes, &auditType); err != nil {
		t.Fatalf("read event and audit: %v", err)
	}
	if payloadHash != base64.RawURLEncoding.EncodeToString(c.InputHash) {
		t.Fatalf("event payload input_hash %q", payloadHash)
	}
	if auditType != "SCORE_GENERATED" || !slices.Contains(modelVersions, scoring.StubModelVersion) ||
		!slices.Contains(modelVersions, scoring.FeaturesV0.Version) || !slices.Contains(reasonCodes, "STUB_ENGINE") {
		t.Fatalf("audit %s model_versions %v reason_codes %v", auditType, modelVersions, reasonCodes)
	}
	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}

	current, err := scoring.Current(context.Background(), f.pool, f.tenantID, session)
	if err != nil || current.ScoreResultID != rec.ScoreResultID {
		t.Fatalf("Current: %v %v", current.ScoreResultID, err)
	}
}

// A failed gate is recorded as NOT_SCORED with no engine call, and nothing can
// re-score it.
func TestAFailedGateIsRecordedAsNotScoredWithoutCallingTheEngine(t *testing.T) {
	f := newStoreFixture(t)
	engine := &spy{Engine: scoring.StubV0{}}
	s := f.scorer(t, engine)
	session := f.session(t)

	c := f.compute(t, s, session, withEvidence(verification.ResultFail, verification.EvidenceLiveness), scoring.StubModelVersion)
	rec, err := f.record(t, s, session, c, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if engine.calls.Load() != 0 {
		t.Fatalf("the engine was called %d times for a failed gate", engine.calls.Load())
	}
	stored := f.load(t, rec.ScoreResultID)
	if stored.State != scoring.StateNotScored || stored.Result.Score != nil ||
		!slices.Contains(stored.Result.ReasonCodes, scoring.ReasonHardGateFailed) {
		t.Fatalf("stored %s score %v reasons %v", stored.State, stored.Result.Score, stored.Result.ReasonCodes)
	}

	// A different result for the session cannot be added beside it, and it
	// cannot be superseded.
	other := f.compute(t, s, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)
	if _, err := f.record(t, s, session, other, nil); !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("a second result beside NOT_SCORED: %v, want CONFLICT", err)
	}
	if _, err := f.record(t, s, session, other, &rec.ScoreResultID); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("superseding NOT_SCORED: %v, want ILLEGAL_TRANSITION", err)
	}
}

func TestRecordingIsIdempotentOnCommandAndOnNaturalKey(t *testing.T) {
	f := newStoreFixture(t)
	s := f.scorer(t)
	session := f.session(t)
	c := f.compute(t, s, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)

	req := scoring.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: session, Computed: c, CommandID: uuid.NewString(),
	}
	first, err := s.Record(context.Background(), req)
	if err != nil || first.Existing {
		t.Fatalf("first Record: %+v %v", first, err)
	}

	replay, err := s.Record(context.Background(), req)
	if err != nil || !replay.Existing || replay.ScoreResultID != first.ScoreResultID {
		t.Fatalf("replayed command: %+v %v", replay, err)
	}

	req.CommandID = uuid.NewString()
	again, err := s.Record(context.Background(), req)
	if err != nil || !again.Existing || again.ScoreResultID != first.ScoreResultID {
		t.Fatalf("same input under another command: %+v %v", again, err)
	}

	var rows int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM score_results WHERE session_id = $1`, session).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("%d results stored for one input (%v)", rows, err)
	}

	different := f.compute(t, s, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)
	if _, err := f.record(t, s, session, different, nil); !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("a different result without superseding: %v, want CONFLICT", err)
	}
}

// Concurrent commands scoring the same input settle on one row.
func TestConcurrentRecordsOfOneInputSettleOnOneResult(t *testing.T) {
	f := newStoreFixture(t)
	s := f.scorer(t)
	session := f.session(t)
	c := f.compute(t, s, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)

	const workers = 8
	ids := make([]uuid.UUID, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec, err := s.Record(context.Background(), scoring.RecordRequest{
				TenantID: f.tenantID, InstitutionID: f.instID, SessionID: session, Computed: c, CommandID: uuid.NewString(),
			})
			ids[i], errs[i] = rec.ScoreResultID, err
		}()
	}
	close(start)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("worker %d recorded %s, worker 0 recorded %s", i, ids[i], ids[0])
		}
	}
}

// §30.18: a re-score supersedes; the prior result is never edited.
func TestAReScoreSupersedesThePriorResultWithoutChangingIt(t *testing.T) {
	f := newStoreFixture(t)
	s := f.scorer(t)
	session := f.session(t)

	// The first score errors: liveness came back UNKNOWN.
	unknown := f.compute(t, s, session, withEvidence(verification.ResultUnknown, verification.EvidenceLiveness), scoring.StubModelVersion)
	first, err := f.record(t, s, session, unknown, nil)
	if err != nil || first.Status != scoring.StatusErrored {
		t.Fatalf("first: %+v %v", first, err)
	}
	before := f.load(t, first.ScoreResultID)

	// Manual review attaches new evidence and re-scores.
	fresh := f.compute(t, s, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)
	second, err := f.record(t, s, session, fresh, &first.ScoreResultID)
	if err != nil || second.Status != scoring.StatusGenerated {
		t.Fatalf("re-score: %+v %v", second, err)
	}

	after := f.load(t, first.ScoreResultID)
	if after.State != scoring.StateSuperseded || after.SupersededBy == nil || *after.SupersededBy != second.ScoreResultID {
		t.Fatalf("prior result state %s superseded_by %v", after.State, after.SupersededBy)
	}
	if !bytes.Equal(canonical(t, after.Result), canonical(t, before.Result)) || !bytes.Equal(after.InputHash, before.InputHash) {
		t.Fatal("superseding changed the prior result's content")
	}
	replacement := f.load(t, second.ScoreResultID)
	if replacement.Supersedes == nil || *replacement.Supersedes != first.ScoreResultID {
		t.Fatalf("the re-score does not name what it supersedes: %v", replacement.Supersedes)
	}
	if current, _ := scoring.Current(context.Background(), f.pool, f.tenantID, session); current.ScoreResultID != second.ScoreResultID {
		t.Fatalf("current result is %s, want the re-score", current.ScoreResultID)
	}

	// The superseded input cannot come back as a new answer.
	if _, err := f.record(t, s, session, unknown, &second.ScoreResultID); !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("re-recording a superseded input: %v, want CONFLICT", err)
	}
	// A result already superseded cannot be superseded again.
	third := f.compute(t, s, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)
	if _, err := f.record(t, s, session, third, &first.ScoreResultID); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("superseding an already superseded result: %v, want ILLEGAL_TRANSITION", err)
	}

	// Nor can another session's result.
	otherSession := f.session(t)
	foreign := f.compute(t, s, otherSession, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)
	if _, err := f.record(t, s, otherSession, foreign, &second.ScoreResultID); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("superseding another session's result: %v, want PRECONDITION_FAILED", err)
	}
	// The database refuses the same link written directly.
	foreignRec, err := f.record(t, s, otherSession, foreign, nil)
	if err != nil {
		t.Fatalf("record for the other session: %v", err)
	}
	_, err = f.pool.Exec(context.Background(), `
		UPDATE score_results SET state = 'SUPERSEDED', superseded_by = $1 WHERE score_result_id = $2`,
		foreignRec.ScoreResultID, second.ScoreResultID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "score_results_superseded_by_same_session" {
		t.Fatalf("a cross-session successor written directly: %v", err)
	}

	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

// §27.8 Historical stability: registering a new engine changes no stored
// result, and the database refuses to let anything else change one either.
func TestStoredResultsSurviveANewEngineVersion(t *testing.T) {
	f := newStoreFixture(t)
	session := f.session(t)
	old := f.scorer(t)
	c := f.compute(t, old, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)
	rec, err := f.record(t, old, session, c, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	before := f.load(t, rec.ScoreResultID)

	v1 := fakeEngine{version: "score-test-v1", schema: scoring.FeaturesV0.Version,
		score: func(_ context.Context, in scoring.Input) (scoring.Result, error) {
			n := 17
			return scoring.Result{Status: scoring.StatusGenerated, Score: &n, ModelVersion: "score-test-v1",
				FeatureSchemaVersion: scoring.FeaturesV0.Version, ScoringConfigVersion: "weights-1",
				EngineBuildDigest: "sha256:test", ReasonCodes: []string{}}, nil
		}}
	upgraded := f.scorer(t, scoring.StubV0{}, v1)
	next := f.compute(t, upgraded, session, withEvidence(verification.ResultPass, ""), "score-test-v1")
	if _, err := f.record(t, upgraded, session, next, &rec.ScoreResultID); err != nil {
		t.Fatalf("record under the new engine: %v", err)
	}

	after := f.load(t, rec.ScoreResultID)
	if !bytes.Equal(canonical(t, after.Result), canonical(t, before.Result)) || *after.Result.Score != *before.Result.Score {
		t.Fatalf("a stored result changed after a new engine was registered:\nbefore %s\nafter  %s",
			canonical(t, before.Result), canonical(t, after.Result))
	}

	for _, attempt := range []struct{ name, sql string }{
		{"rescore in place", `UPDATE score_results SET score = 999 WHERE score_result_id = $1`},
		{"relabel the model", `UPDATE score_results SET model_version = 'score-test-v1' WHERE score_result_id = $1`},
		{"rewrite the input hash", `UPDATE score_results SET input_hash = sha256(input_hash) WHERE score_result_id = $1`},
		{"repoint the successor", `UPDATE score_results SET superseded_by = score_result_id WHERE score_result_id = $1`},
		{"edit a feature", `UPDATE score_features SET value_ppm = 0 WHERE score_result_id = $1`},
		{"delete the result", `DELETE FROM score_results WHERE score_result_id = $1`},
	} {
		_, err := f.pool.Exec(context.Background(), attempt.sql, rec.ScoreResultID)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) {
			t.Fatalf("%s: the database allowed it (%v)", attempt.name, err)
		}
	}
	if final := f.load(t, rec.ScoreResultID); !bytes.Equal(canonical(t, final.Result), canonical(t, before.Result)) {
		t.Fatal("a stored result changed")
	}
}

// Migration 000038 and §27.5: an engine fault is not an answer about the input.
//
// Results are deduplicated on the input hash because scoring is deterministic —
// the same input under the same model is the same result, and a second row
// would be noise. An engine fault breaks that reasoning: ENGINE_FAILED and
// TIMEOUT describe the engine at a moment, not the input. Treating one as the
// answer for that input made a broken engine's verdict permanent, so F6's
// recovery ("fix engine; rescore") could not happen — found by T-FR-06.
//
// The distinction is between a result that is a function of its input and one
// that is not; the test asserts both sides of it.
func TestAnEngineFaultIsNotThePermanentAnswerForAnInput(t *testing.T) {
	f := newStoreFixture(t)
	s := f.scorer(t)
	ctx := context.Background()

	// One input, computed once. Only the engine's verdict differs below, so
	// the input hash is identical throughout.
	session := f.session(t)
	good := f.compute(t, s, session, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)
	broken := erroredAs(good, scoring.ReasonEngineFailed)

	req := scoring.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: session,
		Computed: broken, CommandID: uuid.NewString(),
	}
	fault, err := s.Record(ctx, req)
	if err != nil || fault.Existing {
		t.Fatalf("recording the engine's failure: %+v %v", fault, err)
	}

	// A redelivered message is still a replay: it writes nothing new.
	replay, err := s.Record(ctx, req)
	if err != nil || !replay.Existing || replay.ScoreResultID != fault.ScoreResultID {
		t.Fatalf("replaying the same command: %+v %v", replay, err)
	}

	// The engine is mended and the same input scored again. This is the line
	// the migration draws: the fault was never the answer.
	mended, err := s.Record(ctx, scoring.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: session,
		Computed: good, Supersedes: &fault.ScoreResultID, CommandID: uuid.NewString(),
	})
	if err != nil || mended.Existing {
		t.Fatalf("scoring the same input after the engine was mended: %+v %v", mended, err)
	}
	if mended.ScoreResultID == fault.ScoreResultID {
		t.Fatal("the mended engine's score reused the failure's row; a result is never edited")
	}
	if st := f.load(t, fault.ScoreResultID); st.State != scoring.StateSuperseded {
		t.Fatalf("the failure is %s after the re-score, want SUPERSEDED", st.State)
	}
	var rows int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM score_results WHERE session_id = $1`, session).Scan(&rows); err != nil {
		t.Fatalf("count results: %v", err)
	}
	if rows != 2 {
		t.Fatalf("%d results for one input, want the failure and the score that replaced it", rows)
	}

	// The other side of the distinction. A result that ERRORED because the
	// input was incomplete *is* a statement about that input: scored again it
	// would say the same thing, so it stays the answer and no second row is
	// written. Without this, a reviewer could re-roll an unfinished session.
	incomplete := f.session(t)
	ic := f.compute(t, s, incomplete, withEvidence(verification.ResultPass, ""), scoring.StubModelVersion)
	missing := erroredAs(ic, scoring.ReasonMissingFeature)
	first, err := s.Record(ctx, scoring.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: incomplete,
		Computed: missing, CommandID: uuid.NewString(),
	})
	if err != nil || first.Existing {
		t.Fatalf("recording a missing feature: %+v %v", first, err)
	}
	again, err := s.Record(ctx, scoring.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: incomplete,
		Computed: missing, CommandID: uuid.NewString(),
	})
	if err != nil || !again.Existing || again.ScoreResultID != first.ScoreResultID {
		t.Fatalf("the same incomplete input under another command: %+v %v", again, err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM score_results WHERE session_id = $1`, incomplete).Scan(&rows); err != nil {
		t.Fatalf("count results: %v", err)
	}
	if rows != 1 {
		t.Fatalf("%d results for one incomplete input, want 1", rows)
	}
}

// erroredAs keeps a computed input and replaces its result with an ERRORED one,
// which is how a test gets two different verdicts over one input hash.
func erroredAs(c scoring.Computed, reason string) scoring.Computed {
	c.Result = scoring.Result{
		Status: scoring.StatusErrored, ModelVersion: c.Result.ModelVersion,
		FeatureSchemaVersion: c.Result.FeatureSchemaVersion, ScoringConfigVersion: "none",
		EngineBuildDigest: "none", ReasonCodes: []string{reason},
	}
	return c
}
