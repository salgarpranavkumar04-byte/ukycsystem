package policy_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

type decisionsFixture struct {
	pool      *pgxpool.Pool
	tenantID  uuid.UUID
	instID    uuid.UUID
	policy    *policy.Policy
	scorer    *scoring.Scorer
	decisions *policy.Decisions
}

var (
	orchestrator = applier.Actor{Kind: fsm.ActorService, ID: "svc_orchestrator"}
	reviewer     = applier.Actor{Kind: fsm.ActorReviewer, ID: "rev_7f3a"}
)

func newDecisionsFixture(t *testing.T) *decisionsFixture {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping decisions store test: set APP_DSN")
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

	key := func(p string) []byte { return []byte("decisions-test-" + p + "-key-0123456789abcdefghij") }
	keys, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: key("event"), digest.PurposeAudit: key("audit"),
		digest.PurposeIndex: key("index"), digest.PurposeScoring: key("scoring"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	app, err := applier.New(pool, keys, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	reg, err := scoring.NewRegistry(scoring.StubV0{})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	scorer, err := scoring.NewScorer(app, reg, keys, orchestrator.ID, time.Second)
	if err != nil {
		t.Fatalf("NewScorer: %v", err)
	}
	decisions, err := policy.NewDecisions(app)
	if err != nil {
		t.Fatalf("NewDecisions: %v", err)
	}

	f := &decisionsFixture{pool: pool, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7()),
		policy: devPolicy(t), scorer: scorer, decisions: decisions}
	f.exec(t, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','decisions test')`, f.tenantID)
	f.exec(t, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Decision Bank','ACTIVE','dev')`, f.instID, f.tenantID, "LEI-"+f.instID.String())
	return f
}

func (f *decisionsFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec: %v\n%s", err, sql)
	}
}

func (f *decisionsFixture) session(t *testing.T) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype,
		state, check_plan_version, created_by, expires_at)
		VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL','SCORING','plan-v1','prin_1', now() + interval '1 day')`,
		id, f.tenantID, f.instID)
	return id
}

// decide scores a session and decides it, the way the orchestrator will.
func (f *decisionsFixture) decide(t *testing.T, sessionID uuid.UUID, s *session) (policy.Decision, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	verdict, err := gates.Evaluate(s.in)
	if err != nil {
		t.Fatalf("gates.Evaluate: %v", err)
	}
	c, err := f.scorer.Compute(ctx, s.in, verdict, f.instID, sessionID, scoring.StubModelVersion)
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	rec, err := f.scorer.Record(ctx, scoring.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: sessionID, Computed: c, CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("record score: %v", err)
	}
	d, err := f.policy.Decide(policy.Input{
		SessionType: gates.SessionFull, Subtype: "INITIAL", Gates: verdict, Evidence: s.in.Evidence,
		Score: &policy.ScoreRef{ID: rec.ScoreResultID, Status: c.Result.Status, Score: c.Result.Score},
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	return d, rec.ScoreResultID
}

func (f *decisionsFixture) record(t *testing.T, sessionID uuid.UUID, d policy.Decision, actor applier.Actor, supersedes *uuid.UUID) (policy.Recorded, error) {
	t.Helper()
	return f.decisions.Record(context.Background(), policy.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: sessionID,
		Decision: d, Actor: actor, Supersedes: supersedes, CommandID: uuid.NewString(),
	})
}

func (f *decisionsFixture) resolve(t *testing.T, s *session, outcome policy.Outcome) policy.Decision {
	t.Helper()
	verdict, err := gates.Evaluate(s.in)
	if err != nil {
		t.Fatalf("gates.Evaluate: %v", err)
	}
	d, err := f.policy.Resolve(policy.Resolution{
		SessionType: gates.SessionFull, Subtype: "INITIAL", Outcome: outcome,
		ReasonCodes: []string{"MANUAL_PROVIDER_CHECK"}, ReviewerID: reviewer.ID, SessionCreatedBy: "prin_1",
		Gates: verdict, PriorOutcome: policy.OutcomeManualReview,
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return d
}

func TestADecisionIsStoredWithThePolicyThatMadeIt(t *testing.T) {
	f := newDecisionsFixture(t)
	sessionID := f.session(t)
	d, scoreID := f.decide(t, sessionID, passing().set(verification.EvidenceLiveness, verification.ResultUnknown, "PROVIDER_UNAVAILABLE"))
	if d.Outcome != policy.OutcomeManualReview {
		t.Fatalf("fixture decision is %s", d.Outcome)
	}

	req := policy.RecordRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: sessionID,
		Decision: d, Actor: orchestrator, CommandID: uuid.NewString(),
	}
	rec, err := f.decisions.Record(context.Background(), req)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	stored, err := policy.Load(context.Background(), f.pool, f.tenantID, rec.DecisionID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if stored.State != policy.StateFinal || stored.DecidedBy != orchestrator.ID ||
		stored.Decision.Outcome != d.Outcome || stored.Decision.Rule != d.Rule ||
		stored.Decision.PolicyVersion != f.policy.Version() || stored.Decision.PolicyDigest != f.policy.Digest() ||
		!slices.Equal(stored.Decision.ReasonCodes, d.ReasonCodes) || *stored.Decision.ScoreResultID != scoreID ||
		len(stored.Decision.GateResults) != 8 || stored.Decision.GateResults[gates.LiveInitial] != verification.ResultUnknown {
		t.Fatalf("stored %+v\ndecided %+v", stored, d)
	}

	var policyVersion string
	var reasons []string
	if err := f.pool.QueryRow(context.Background(), `
		SELECT a.policy_version, a.reason_codes FROM audit_records a
		  JOIN domain_events e ON e.event_id = a.event_id
		 WHERE e.aggregate_id = $1`, rec.DecisionID).Scan(&policyVersion, &reasons); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if policyVersion != f.policy.Version() || !slices.Contains(reasons, policy.ReasonInsufficientEvidence) {
		t.Fatalf("audit policy_version %q reasons %v", policyVersion, reasons)
	}

	replay, err := f.decisions.Record(context.Background(), req)
	if err != nil || !replay.Existing || replay.DecisionID != rec.DecisionID {
		t.Fatalf("replay: %+v %v", replay, err)
	}
	if _, err := f.record(t, sessionID, d, orchestrator, nil); !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("a second standing decision: %v, want CONFLICT", err)
	}
	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestAReviewResolutionSupersedesTheDecisionUnderReview(t *testing.T) {
	f := newDecisionsFixture(t)
	sessionID := f.session(t)
	s := passing().set(verification.EvidenceLiveness, verification.ResultUnknown, "PROVIDER_UNAVAILABLE")
	d, _ := f.decide(t, sessionID, s)
	review, err := f.record(t, sessionID, d, orchestrator, nil)
	if err != nil {
		t.Fatalf("record review decision: %v", err)
	}

	resolution := f.resolve(t, s, policy.OutcomeVerified)
	if _, err := f.record(t, sessionID, resolution, orchestrator, &review.DecisionID); err == nil {
		t.Fatal("a resolution was recorded under a service identity")
	}
	if _, err := f.record(t, sessionID, resolution, reviewer, nil); err == nil {
		t.Fatal("a resolution was recorded without superseding anything")
	}

	resolved, err := f.record(t, sessionID, resolution, reviewer, &review.DecisionID)
	if err != nil {
		t.Fatalf("record resolution: %v", err)
	}
	prior, _ := policy.Load(context.Background(), f.pool, f.tenantID, review.DecisionID)
	if prior.State != policy.StateSuperseded || prior.SupersededBy == nil || *prior.SupersededBy != resolved.DecisionID ||
		prior.Decision.Outcome != policy.OutcomeManualReview {
		t.Fatalf("prior decision %+v", prior)
	}
	current, err := policy.Current(context.Background(), f.pool, f.tenantID, sessionID)
	if err != nil || current.DecisionID != resolved.DecisionID || current.DecidedBy != reviewer.ID ||
		current.Decision.Basis != policy.BasisManualReview || *current.Supersedes != review.DecisionID {
		t.Fatalf("current decision %+v %v", current, err)
	}

	// A VERIFIED decision is not under review, and cannot be superseded.
	again := f.resolve(t, s, policy.OutcomeRejected)
	if _, err := f.record(t, sessionID, again, reviewer, &resolved.DecisionID); !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("superseding a VERIFIED decision: %v, want CONFLICT", err)
	}
	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestTheDatabaseHoldsTheDecisionInvariants(t *testing.T) {
	f := newDecisionsFixture(t)
	sessionID := f.session(t)
	d, _ := f.decide(t, sessionID, passing().set(verification.EvidenceIdentityMatch, verification.ResultFail))
	if d.Outcome != policy.OutcomeRejected {
		t.Fatalf("fixture decision is %s", d.Outcome)
	}
	rejected, err := f.record(t, sessionID, d, orchestrator, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}

	other := f.session(t)
	otherDecision, otherScore := f.decide(t, other, passing().set(verification.EvidenceLiveness, verification.ResultUnknown, "PROVIDER_TIMEOUT"))
	underReview, err := f.record(t, other, otherDecision, orchestrator, nil)
	if err != nil {
		t.Fatalf("Record other: %v", err)
	}

	// Through the service: another session's decision cannot be superseded.
	resolution := f.resolve(t, passing(), policy.OutcomeVerified)
	if _, err := f.record(t, sessionID, resolution, reviewer, &underReview.DecisionID); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("superseding another session's decision: %v, want PRECONDITION_FAILED", err)
	}

	// Directly: every invariant is the database's too. Each attempt breaks one
	// rule only, and must be refused by that rule.
	third := f.session(t)
	digestA := "sha256:" + string(make64('a'))
	insert := func(session uuid.UUID, typ, outcome, basis string, score, supersedes *uuid.UUID) string {
		return `INSERT INTO decisions (decision_id, tenant_id, institution_id, session_id, decision_type, outcome, rule,
			reason_codes, gate_results, score_result_id, policy_version, policy_digest, basis, decided_by,
			supersedes_decision_id, state)
			VALUES ('` + uuid.NewString() + `', '` + f.tenantID.String() + `', '` + f.instID.String() + `', '` + session.String() + `',
			'` + typ + `', '` + outcome + `', 'R6_OTHERWISE', '{X}', '{}', ` + sqlID(score) + `, 'policy-v1.0.0',
			'` + digestA + `', '` + basis + `', 'actor', ` + sqlID(supersedes) + `, 'FINAL')`
	}
	for _, attempt := range []struct{ name, sql, code, constraint string }{
		{"reverse a rejection", `UPDATE decisions SET outcome = 'VERIFIED' WHERE decision_id = '` + rejected.DecisionID.String() + `'`,
			"42501", ""},
		{"rewrite the policy digest", `UPDATE decisions SET policy_digest = '` + digestA + `' WHERE decision_id = '` + rejected.DecisionID.String() + `'`,
			"42501", ""},
		{"delete a decision", `DELETE FROM decisions WHERE decision_id = '` + rejected.DecisionID.String() + `'`,
			"42501", ""},
		{"supersede a rejection", `UPDATE decisions SET state = 'SUPERSEDED', superseded_by = '` + uuid.NewString() + `'
			WHERE decision_id = '` + rejected.DecisionID.String() + `'`,
			"23514", "decisions_only_review_is_superseded"},
		{"a second standing decision", insert(sessionID, "ONBOARDING", "VERIFIED", "AUTOMATED", &otherScore, nil),
			"23505", "decisions_one_final"},
		{"a score result from another session", insert(third, "ONBOARDING", "VERIFIED", "AUTOMATED", &otherScore, nil),
			"23503", "decisions_score_result_same_session"},
		{"an onboarding decision with no score result", insert(third, "ONBOARDING", "VERIFIED", "AUTOMATED", nil, nil),
			"23514", "decisions_onboarding_has_score_result"},
		{"a resolution that stays in review", insert(third, "MANUAL_REVIEW_RESOLUTION", "MANUAL_REVIEW", "MANUAL_REVIEW", nil, &underReview.DecisionID),
			"23514", "decisions_resolution_is_final_outcome"},
		{"a resolution that supersedes nothing", insert(third, "MANUAL_REVIEW_RESOLUTION", "VERIFIED", "MANUAL_REVIEW", nil, nil),
			"23514", "decisions_resolution_supersedes"},
		{"a resolution that claims to be automated", insert(third, "MANUAL_REVIEW_RESOLUTION", "VERIFIED", "AUTOMATED", nil, &underReview.DecisionID),
			"23514", "decisions_basis_matches_type"},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			_, err := f.pool.Exec(context.Background(), attempt.sql)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) {
				t.Fatalf("the database allowed it (%v)", err)
			}
			if pgErr.Code != attempt.code || pgErr.ConstraintName != attempt.constraint {
				t.Fatalf("refused with %s %q (%s), want %s %q", pgErr.Code, pgErr.ConstraintName, pgErr.Message, attempt.code, attempt.constraint)
			}
		})
	}

	stored, err := policy.Load(context.Background(), f.pool, f.tenantID, rejected.DecisionID)
	if err != nil || stored.Decision.Outcome != policy.OutcomeRejected || stored.State != policy.StateFinal {
		t.Fatalf("the rejection changed: %+v %v", stored, err)
	}
}

func sqlID(id *uuid.UUID) string {
	if id == nil {
		return "NULL"
	}
	return "'" + id.String() + "'"
}

func make64(c byte) []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return b
}
