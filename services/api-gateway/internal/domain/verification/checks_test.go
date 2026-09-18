package verification_test

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

func keyring(t *testing.T) *digest.Keyring {
	t.Helper()
	k, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent:   []byte("checks-test-event-key-0123456789ab"),
		digest.PurposeAudit:   []byte("checks-test-audit-key-0123456789ab"),
		digest.PurposeIndex:   []byte("checks-test-index-key-0123456789ab"),
		digest.PurposeScoring: []byte("checks-test-scoring-key-0123456789a"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	return k
}

type checksFixture struct {
	*fixture
	checks *verification.Checks
}

func newChecksFixture(t *testing.T) *checksFixture {
	t.Helper()
	f := newFixture(t)
	keys := keyring(t)

	app, err := applier.New(f.pool, keys, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	checks, err := verification.NewChecks(app, f.pool, keys, "svc_orchestrator")
	if err != nil {
		t.Fatalf("NewChecks: %v", err)
	}
	return &checksFixture{fixture: f, checks: checks}
}

func (f *checksFixture) schedule(t *testing.T, typ verification.EvidenceType, cap int) verification.CheckRef {
	t.Helper()
	ref, err := f.checks.Schedule(context.Background(), verification.ScheduleRequest{
		TenantID:      f.tenantID,
		InstitutionID: f.instID,
		SessionID:     f.sessionID,
		CheckType:     typ,
		SubjectRef:    "ovd_" + uuid.NewString(),
		ProviderID:    "standin-docs",
		AttemptCap:    cap,
		CommandID:     uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Schedule: %v", err)
	}
	return ref
}

func (f *checksFixture) claim(t *testing.T, ref verification.CheckRef) {
	t.Helper()
	if err := f.checks.Claim(context.Background(), ref, "worker-1", time.Minute, uuid.NewString()); err != nil {
		t.Fatalf("Claim: %v", err)
	}
}

func provenance() verification.Provenance {
	return verification.Provenance{
		ProviderID:        "standin-docs",
		ProviderVersion:   "1.0.0",
		ProviderClass:     verification.ClassStandIn,
		ThresholdsVersion: "thr-v1",
	}
}

func finding(result verification.Result, reasons ...string) verification.Finding {
	d := sha256.Sum256([]byte("a scanned document " + uuid.NewString()))
	return verification.Finding{
		Result:      result,
		ReasonCodes: reasons,
		Provenance:  provenance(),
		InputDigest: d[:],
		ObservedAt:  time.Now().Add(-time.Second),
		ValidFor:    24 * time.Hour,
	}
}

func (f *checksFixture) checkState(t *testing.T, ref verification.CheckRef) (string, *time.Time) {
	t.Helper()
	var (
		state string
		lease *time.Time
	)
	if err := f.pool.QueryRow(context.Background(),
		`SELECT state, lease_until FROM verification_checks WHERE check_id = $1`, ref.CheckID).Scan(&state, &lease); err != nil {
		t.Fatalf("read check: %v", err)
	}
	return state, lease
}

func (f *checksFixture) evidenceCount(t *testing.T, where string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM evidence WHERE session_id = $1 AND `+where,
		append([]any{f.sessionID}, args...)...).Scan(&n); err != nil {
		t.Fatalf("count evidence: %v", err)
	}
	return n
}

// ---------------------------------------------------------------- schedule and claim

func TestScheduleCreatesAFirstAttemptQueuedForAWorker(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)

	state, _ := f.checkState(t, ref)
	if state != "REQUESTED" {
		t.Fatalf("a scheduled check is %s, want REQUESTED", state)
	}

	var queued int
	if err := f.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM outbox o JOIN domain_events e ON e.event_id = o.event_id
		 WHERE e.aggregate_id = $1 AND o.topic = 'verification_check'`, ref.CheckID).Scan(&queued); err != nil {
		t.Fatalf("count outbox: %v", err)
	}
	if queued != 1 {
		t.Fatalf("%d outbox messages for a scheduled check, want 1; a worker would never hear of it", queued)
	}
}

func TestSchedulingTheSameCommandTwiceCreatesOneAttempt(t *testing.T) {
	f := newChecksFixture(t)
	req := verification.ScheduleRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: f.sessionID,
		CheckType: verification.EvidenceLiveness, SubjectRef: "capture_01",
		ProviderID: "standin-liveness", AttemptCap: 3, CommandID: uuid.NewString(),
	}

	first, err := f.checks.Schedule(context.Background(), req)
	if err != nil {
		t.Fatalf("Schedule: %v", err)
	}
	second, err := f.checks.Schedule(context.Background(), req)
	if err != nil {
		t.Fatalf("replayed Schedule: %v", err)
	}
	if first.CheckID != second.CheckID {
		t.Fatal("a replayed schedule reported a different attempt")
	}

	var n int
	if err := f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM verification_checks WHERE session_id = $1 AND subject_ref = 'capture_01'`,
		f.sessionID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("%d attempts after scheduling one command twice", n)
	}
}

func TestAClaimTakesALeaseComputedByTheDatabase(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)
	f.claim(t, ref)

	state, lease := f.checkState(t, ref)
	if state != "IN_PROGRESS" {
		t.Fatalf("a claimed check is %s", state)
	}
	if lease == nil {
		t.Fatal("a claimed check has no lease")
	}

	var dbNow time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT now()`).Scan(&dbNow); err != nil {
		t.Fatalf("now: %v", err)
	}
	if d := lease.Sub(dbNow); d < 30*time.Second || d > 70*time.Second {
		t.Fatalf("lease ends %v after the database's now, want about a minute", d)
	}
}

// ---------------------------------------------------------------- complete

func TestACompletedCheckProducesExactlyOneEvidenceRecord(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)
	f.claim(t, ref)

	evidenceID, err := f.checks.Complete(context.Background(), ref, finding(verification.ResultPass), uuid.NewString())
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	state, lease := f.checkState(t, ref)
	if state != "COMPLETED" {
		t.Fatalf("check is %s after completion", state)
	}
	if lease != nil {
		t.Fatal("a completed check still holds a lease")
	}

	var (
		checkID       uuid.UUID
		result, class string
		evState       string
		context_      string
	)
	if err := f.pool.QueryRow(context.Background(),
		`SELECT check_id, result, provider_class, state, context FROM evidence WHERE evidence_id = $1`, evidenceID).
		Scan(&checkID, &result, &class, &evState, &context_); err != nil {
		t.Fatalf("read evidence: %v", err)
	}
	if checkID != ref.CheckID || result != "PASS" || class != "STAND_IN" || evState != "ACTIVE" {
		t.Fatalf("evidence is check=%s result=%s class=%s state=%s", checkID, result, class, evState)
	}
	if context_ != "INITIAL_KYC" {
		t.Fatalf("an INITIAL session's evidence has context %s", context_)
	}

	var statusEvents int
	if err := f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM evidence_status_events WHERE evidence_id = $1 AND status = 'ACTIVE'`, evidenceID).
		Scan(&statusEvents); err != nil {
		t.Fatalf("count status events: %v", err)
	}
	if statusEvents != 1 {
		t.Fatalf("%d ACTIVE status events, want 1", statusEvents)
	}
}

func TestAnUnclaimedCheckCannotBeCompleted(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)

	_, err := f.checks.Complete(context.Background(), ref, finding(verification.ResultPass), uuid.NewString())
	if !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("got %v, want ILLEGAL_TRANSITION", err)
	}
	if n := f.evidenceCount(t, "check_id = $2", ref.CheckID); n != 0 {
		t.Fatalf("%d evidence records for a check that was never claimed", n)
	}
}

func TestAReplayedCompletionDoesNotRecordASecondFinding(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)
	f.claim(t, ref)

	cmd := uuid.NewString()
	first, err := f.checks.Complete(context.Background(), ref, finding(verification.ResultPass), cmd)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	second, err := f.checks.Complete(context.Background(), ref, finding(verification.ResultPass), cmd)
	if err != nil {
		t.Fatalf("replayed Complete: %v", err)
	}
	if first != second {
		t.Fatal("a replayed completion reported a different evidence record")
	}
	if n := f.evidenceCount(t, "check_id = $2", ref.CheckID); n != 1 {
		t.Fatalf("%d evidence records after a completion and its replay", n)
	}
}

func TestIncompleteFindingsAreRefusedBeforeTheDatabase(t *testing.T) {
	f := newChecksFixture(t)

	cases := map[string]func(verification.Finding) verification.Finding{
		"no provider id": func(x verification.Finding) verification.Finding {
			x.Provenance.ProviderID = ""
			return x
		},
		"unknown provider class": func(x verification.Finding) verification.Finding {
			x.Provenance.ProviderClass = "TRUSTED_PROBABLY"
			return x
		},
		"no thresholds version": func(x verification.Finding) verification.Finding {
			x.Provenance.ThresholdsVersion = ""
			return x
		},
		"short input digest": func(x verification.Finding) verification.Finding {
			x.InputDigest = []byte("short")
			return x
		},
		"invented result": func(x verification.Finding) verification.Finding {
			x.Result = "MOSTLY"
			return x
		},
		"quality out of range": func(x verification.Finding) verification.Finding {
			q := 1001
			x.Quality = &q
			return x
		},
		"FAIL with no reason": func(x verification.Finding) verification.Finding {
			x.Result = verification.ResultFail
			x.ReasonCodes = nil
			return x
		},
		"UNKNOWN with no reason": func(x verification.Finding) verification.Finding {
			x.Result = verification.ResultUnknown
			x.ReasonCodes = nil
			return x
		},
		"no freshness bound": func(x verification.Finding) verification.Finding {
			x.ValidFor = 0
			return x
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)
			f.claim(t, ref)
			if _, err := f.checks.Complete(context.Background(), ref, mutate(finding(verification.ResultPass)), uuid.NewString()); err == nil {
				t.Fatalf("a finding with %s was recorded", name)
			}
			if state, _ := f.checkState(t, ref); state != "IN_PROGRESS" {
				t.Fatalf("a refused finding still moved the check to %s", state)
			}
		})
	}
}

func TestMLFindingsMustNameTheirModel(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceLiveness, 3)
	f.claim(t, ref)

	_, err := f.checks.Complete(context.Background(), ref, finding(verification.ResultPass), uuid.NewString())
	if err == nil || !strings.Contains(err.Error(), "model") {
		t.Fatalf("a liveness finding with no model provenance was accepted: %v", err)
	}

	ml := finding(verification.ResultPass)
	ml.Provenance.ModelID = "standin-liveness"
	ml.Provenance.ModelVersion = "0.1.0"
	ml.Provenance.WeightsDigest = "sha256:stand-in"
	if _, err := f.checks.Complete(context.Background(), ref, ml, uuid.NewString()); err != nil {
		t.Fatalf("a liveness finding with full provenance was refused: %v", err)
	}
}

// ---------------------------------------------------------------- failure and retry

func TestAFailedAttemptIsReplacedByANewRow(t *testing.T) {
	// A retry is a new check with attempt_no + 1 pointing back at the one it
	// replaces. The failed attempt stays exactly as it ended.
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)
	f.claim(t, ref)

	outcome, err := f.checks.Fail(context.Background(), ref,
		verification.Failure{ErrorCode: "HTTP_503", Provenance: provenance()}, uuid.NewString())
	if err != nil {
		t.Fatalf("Fail: %v", err)
	}
	if outcome.NextAttempt == nil || outcome.ExhaustionEvidence != nil {
		t.Fatalf("a first failure under the cap gave %+v, want a next attempt", outcome)
	}

	if state, _ := f.checkState(t, ref); state != "ERRORED" {
		t.Fatalf("the failed attempt is %s, want ERRORED", state)
	}

	var (
		attempt    int
		supersedes uuid.UUID
		state      string
	)
	if err := f.pool.QueryRow(context.Background(),
		`SELECT attempt_no, supersedes_check_id, state FROM verification_checks WHERE check_id = $1`,
		outcome.NextAttempt.CheckID).Scan(&attempt, &supersedes, &state); err != nil {
		t.Fatalf("read the retry: %v", err)
	}
	if attempt != 2 || supersedes != ref.CheckID || state != "REQUESTED" {
		t.Fatalf("the retry is attempt %d superseding %s in %s", attempt, supersedes, state)
	}

	// No evidence: an unreachable provider is not a finding about the customer.
	if n := f.evidenceCount(t, "evidence_type = 'DOCUMENT_SOURCE_SIGNATURE'"); n != 0 {
		t.Fatalf("%d evidence records after an error", n)
	}
}

func TestATimeoutIsRecordedAsATimeout(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)
	f.claim(t, ref)

	if _, err := f.checks.Fail(context.Background(), ref,
		verification.Failure{TimedOut: true, ErrorCode: "LEASE_EXPIRED", Provenance: provenance()}, uuid.NewString()); err != nil {
		t.Fatalf("Fail: %v", err)
	}
	if state, _ := f.checkState(t, ref); state != "TIMED_OUT" {
		t.Fatalf("a timed-out attempt is %s", state)
	}
}

func TestAtTheCapTheCoreWritesUnknownInsteadOfAnotherAttempt(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 2)

	f.claim(t, ref)
	first, err := f.checks.Fail(context.Background(), ref,
		verification.Failure{ErrorCode: "HTTP_503", Provenance: provenance()}, uuid.NewString())
	if err != nil {
		t.Fatalf("first Fail: %v", err)
	}

	second := *first.NextAttempt
	f.claim(t, second)
	outcome, err := f.checks.Fail(context.Background(), second,
		verification.Failure{ErrorCode: "HTTP_503", Provenance: provenance()}, uuid.NewString())
	if err != nil {
		t.Fatalf("second Fail: %v", err)
	}

	if outcome.NextAttempt != nil {
		t.Fatal("a third attempt was scheduled against a cap of two")
	}
	if outcome.ExhaustionEvidence == nil {
		t.Fatal("no exhaustion evidence was written at the cap; the session would wait forever")
	}

	var (
		result  string
		reasons []string
		checkID *uuid.UUID
	)
	if err := f.pool.QueryRow(context.Background(),
		`SELECT result, reason_codes, check_id FROM evidence WHERE evidence_id = $1`, *outcome.ExhaustionEvidence).
		Scan(&result, &reasons, &checkID); err != nil {
		t.Fatalf("read exhaustion evidence: %v", err)
	}
	if result != "UNKNOWN" {
		t.Fatalf("exhaustion evidence says %s; an unreachable provider is UNKNOWN, never PASS or FAIL", result)
	}
	if len(reasons) != 1 || reasons[0] != verification.ReasonProviderUnavailable {
		t.Fatalf("exhaustion evidence gives reasons %v", reasons)
	}
	if checkID != nil {
		t.Fatal("exhaustion evidence claims to come from an attempt; the core wrote it")
	}
}

func TestAPermanentFailureSkipsStraightToExhaustion(t *testing.T) {
	// A provider refusing our credentials will refuse them on every retry.
	// Burning the remaining attempts only delays the answer.
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceSanctionsScreening, 5)
	f.claim(t, ref)

	outcome, err := f.checks.Fail(context.Background(), ref,
		verification.Failure{ErrorCode: "HTTP_401", Permanent: true, Provenance: provenance()}, uuid.NewString())
	if err != nil {
		t.Fatalf("Fail: %v", err)
	}
	if outcome.NextAttempt != nil {
		t.Fatal("a permanent failure scheduled a retry")
	}
	if outcome.ExhaustionEvidence == nil {
		t.Fatal("a permanent failure wrote no exhaustion evidence")
	}

	var reasons []string
	if err := f.pool.QueryRow(context.Background(),
		`SELECT reason_codes FROM evidence WHERE evidence_id = $1`, *outcome.ExhaustionEvidence).Scan(&reasons); err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(reasons) != 1 || reasons[0] != verification.ReasonProviderRejectedRequest {
		t.Fatalf("a permanent failure gives reasons %v", reasons)
	}
}

func TestAReplayedFailureReportsWhatItProduced(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 3)
	f.claim(t, ref)

	cmd := uuid.NewString()
	failure := verification.Failure{ErrorCode: "HTTP_503", Provenance: provenance()}

	first, err := f.checks.Fail(context.Background(), ref, failure, cmd)
	if err != nil {
		t.Fatalf("Fail: %v", err)
	}
	second, err := f.checks.Fail(context.Background(), ref, failure, cmd)
	if err != nil {
		t.Fatalf("replayed Fail: %v", err)
	}
	if second.NextAttempt == nil || second.NextAttempt.CheckID != first.NextAttempt.CheckID {
		t.Fatalf("the replay reported %+v, want the original next attempt", second)
	}

	var attempts int
	if err := f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM verification_checks WHERE supersedes_check_id = $1`, ref.CheckID).Scan(&attempts); err != nil {
		t.Fatalf("count: %v", err)
	}
	if attempts != 1 {
		t.Fatalf("%d replacement attempts after a failure and its replay", attempts)
	}
}

// ---------------------------------------------------------------- supersession

func TestANewFindingSupersedesTheEarlierLiveOne(t *testing.T) {
	// There must never be a moment when two findings for one subject are both
	// live — a decision could otherwise rest on either.
	f := newChecksFixture(t)
	subject := "ovd_" + uuid.NewString()

	firstRef, err := f.checks.Schedule(context.Background(), verification.ScheduleRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: f.sessionID,
		CheckType: verification.EvidenceSanctionsScreening, SubjectRef: subject,
		ProviderID: "standin-screening", AttemptCap: 3, CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Schedule: %v", err)
	}
	f.claim(t, firstRef)
	firstEvidence, err := f.checks.Complete(context.Background(), firstRef,
		finding(verification.ResultUnknown, "SCREENING_LIST_STALE"), uuid.NewString())
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	// A second attempt at the same subject, as a reviewer requesting a re-check
	// would schedule it.
	secondID := uuid.Must(uuid.NewV7())
	mustExec(t, f.pool, `INSERT INTO verification_checks (check_id, tenant_id, session_id, check_type, subject_ref,
		attempt_no, attempt_cap, supersedes_check_id, state, provider_id)
		VALUES ($1,$2,$3,'SANCTIONS_SCREENING',$4,2,3,$5,'IN_PROGRESS','standin-screening')`,
		secondID, f.tenantID, f.sessionID, subject, firstRef.CheckID)
	secondRef := verification.CheckRef{TenantID: f.tenantID, CheckID: secondID}

	secondEvidence, err := f.checks.Complete(context.Background(), secondRef, finding(verification.ResultPass), uuid.NewString())
	if err != nil {
		t.Fatalf("second Complete: %v", err)
	}

	var firstState, secondState string
	if err := f.pool.QueryRow(context.Background(), `SELECT state FROM evidence WHERE evidence_id = $1`, firstEvidence).Scan(&firstState); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := f.pool.QueryRow(context.Background(), `SELECT state FROM evidence WHERE evidence_id = $1`, secondEvidence).Scan(&secondState); err != nil {
		t.Fatalf("read: %v", err)
	}
	if firstState != "SUPERSEDED" || secondState != "ACTIVE" {
		t.Fatalf("after a newer finding: earlier=%s newer=%s, want SUPERSEDED and ACTIVE", firstState, secondState)
	}

	if n := f.evidenceCount(t, "state = 'ACTIVE' AND evidence_type = 'SANCTIONS_SCREENING'"); n != 1 {
		t.Fatalf("%d live findings for one subject", n)
	}
}

// ---------------------------------------------------------------- accountability

func TestEveryStepLeavesAVerifiableAuditTrail(t *testing.T) {
	f := newChecksFixture(t)
	ref := f.schedule(t, verification.EvidenceDocumentSourceSignature, 2)
	f.claim(t, ref)
	first, err := f.checks.Fail(context.Background(), ref,
		verification.Failure{ErrorCode: "HTTP_503", Provenance: provenance()}, uuid.NewString())
	if err != nil {
		t.Fatalf("Fail: %v", err)
	}
	f.claim(t, *first.NextAttempt)
	if _, err := f.checks.Complete(context.Background(), *first.NextAttempt, finding(verification.ResultPass), uuid.NewString()); err != nil {
		t.Fatalf("Complete: %v", err)
	}

	links := readChain(t, f.fixture)
	if len(links) < 6 {
		t.Fatalf("%d audit records for schedule, claim, fail, retry, claim, complete and evidence", len(links))
	}
	if err := audit.VerifyChain(audit.Genesis(), links); err != nil {
		t.Fatalf("the audit chain does not verify: %v", err)
	}
}

func TestAnotherTenantsCheckReadsAsAbsent(t *testing.T) {
	a := newChecksFixture(t)
	b := newChecksFixture(t)
	ref := a.schedule(t, verification.EvidenceDocumentSourceSignature, 3)

	foreign := verification.CheckRef{TenantID: b.tenantID, CheckID: ref.CheckID}
	_, err := b.checks.Complete(context.Background(), foreign, finding(verification.ResultPass), uuid.NewString())
	if !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("got %v, want NOT_FOUND", err)
	}
}

// T-FR-04: a low-quality UNKNOWN is tried again within the cap; the UNKNOWN
// stands until a later finding supersedes it, and at the cap it is final.
func TestALowQualityFindingIsRetriedWithinTheCap(t *testing.T) {
	f := newChecksFixture(t)
	ctx := context.Background()
	ref := f.schedule(t, verification.EvidenceDocumentIntegrity, 3)

	attempt := func(r verification.CheckRef, fnd verification.Finding) *verification.CheckRef {
		t.Helper()
		f.claim(t, r)
		cmd := uuid.NewString()
		if _, err := f.checks.Complete(ctx, r, fnd, cmd); err != nil {
			t.Fatalf("Complete: %v", err)
		}
		// A replayed completion must not schedule a second retry.
		if _, err := f.checks.Complete(ctx, r, fnd, cmd); err != nil {
			t.Fatalf("replayed Complete: %v", err)
		}
		var next uuid.UUID
		err := f.pool.QueryRow(ctx, `SELECT check_id FROM verification_checks WHERE supersedes_check_id = $1`, r.CheckID).Scan(&next)
		if err != nil {
			return nil
		}
		return &verification.CheckRef{TenantID: r.TenantID, CheckID: next}
	}

	second := attempt(ref, finding(verification.ResultUnknown, verification.ReasonLowQuality))
	if second == nil {
		t.Fatal("a low-quality finding with attempts left was not retried")
	}
	if state, _ := f.checkState(t, *second); state != "REQUESTED" {
		t.Fatalf("the retry is %s", state)
	}
	if n := f.evidenceCount(t, "evidence_type = 'DOCUMENT_INTEGRITY' AND state = 'ACTIVE' AND result = 'UNKNOWN'"); n != 1 {
		t.Fatalf("%d live UNKNOWN findings while the retry waits, want 1", n)
	}

	third := attempt(*second, finding(verification.ResultUnknown, verification.ReasonLowQuality))
	if third == nil {
		t.Fatal("the second low-quality finding was not retried")
	}
	if last := attempt(*third, finding(verification.ResultUnknown, verification.ReasonLowQuality)); last != nil {
		t.Fatal("a retry was scheduled past the cap")
	}
	if n := f.evidenceCount(t, "evidence_type = 'DOCUMENT_INTEGRITY' AND state = 'ACTIVE'"); n != 1 {
		t.Fatalf("%d live findings at the cap, want the last one only", n)
	}
	var attempts int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM verification_checks WHERE session_id = $1 AND check_type = 'DOCUMENT_INTEGRITY'`,
		f.sessionID).Scan(&attempts); err != nil || attempts != 3 {
		t.Fatalf("%d attempts (%v), want 3", attempts, err)
	}

	// Other UNKNOWNs are not retried: another attempt would say the same.
	other := f.schedule(t, verification.EvidenceDocumentExpiry, 3)
	if next := attempt(other, finding(verification.ResultUnknown, verification.ReasonInconclusiveSignal)); next != nil {
		t.Fatal("an inconclusive signal was retried")
	}
	if next := attempt(f.schedule(t, verification.EvidenceDocumentSourceSignature, 3), finding(verification.ResultFail, "DOC_SIG_INVALID")); next != nil {
		t.Fatal("a FAIL was retried")
	}
}
