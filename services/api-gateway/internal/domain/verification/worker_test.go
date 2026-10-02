package verification_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// fakeProvider is a scriptable provider for worker tests. It lives in a test
// file: nothing that reaches a build can construct it.
type fakeProvider struct {
	id     string
	calls  atomic.Int32
	behave func(ctx context.Context) (verification.Finding, error)
}

func (p *fakeProvider) ID() string { return p.id }

func (p *fakeProvider) Provenance() verification.Provenance {
	return verification.Provenance{
		ProviderID: p.id, ProviderVersion: "test", ProviderClass: verification.ClassStandIn,
		ThresholdsVersion: "thr-test",
	}
}

func (p *fakeProvider) Evaluate(ctx context.Context, _ verification.ProviderRequest) (verification.Finding, error) {
	p.calls.Add(1)
	return p.behave(ctx)
}

func passing(id string) *fakeProvider {
	p := &fakeProvider{id: id}
	p.behave = func(context.Context) (verification.Finding, error) {
		d := sha256.Sum256([]byte("document " + uuid.NewString()))
		return verification.Finding{
			Result: verification.ResultPass, Provenance: p.Provenance(), InputDigest: d[:],
			ObservedAt: time.Now().Add(-time.Second), ValidFor: time.Hour,
		}, nil
	}
	return p
}

type workerFixture struct {
	*checksFixture
	app     *applier.Applier
	worker  *verification.CheckWorker
	sweeper *verification.LeaseSweeper
}

func newWorkerFixture(t *testing.T, provider verification.Provider, timeout time.Duration) *workerFixture {
	t.Helper()
	f := newChecksFixture(t)

	app, err := applier.New(f.pool, keyring(t), applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	set, err := verification.NewProviderSet(provider)
	if err != nil {
		t.Fatalf("NewProviderSet: %v", err)
	}
	worker, err := verification.NewCheckWorker(f.checks, set, app, f.pool, verification.WorkerConfig{
		Name: "worker-a", Timeout: timeout, Lease: timeout + 30*time.Second,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewCheckWorker: %v", err)
	}
	sweeper, err := verification.NewLeaseSweeper(f.checks, set, f.pool, 100)
	if err != nil {
		t.Fatalf("NewLeaseSweeper: %v", err)
	}
	return &workerFixture{checksFixture: f, app: app, worker: worker, sweeper: sweeper}
}

func (f *workerFixture) scheduleFor(t *testing.T, providerID string, cap int) verification.CheckRef {
	t.Helper()
	ref, err := f.checks.Schedule(context.Background(), verification.ScheduleRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: f.sessionID,
		CheckType: verification.EvidenceDocumentSourceSignature, SubjectRef: "ovd_" + uuid.NewString(),
		ProviderID: providerID, AttemptCap: cap, CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Schedule: %v", err)
	}
	return ref
}

func (f *workerFixture) expireLease(t *testing.T, ref verification.CheckRef) {
	t.Helper()
	mustExec(t, f.pool, `UPDATE verification_checks SET lease_until = now() - interval '1 second' WHERE check_id = $1`, ref.CheckID)
}

func (f *workerFixture) retryOf(t *testing.T, ref verification.CheckRef) (verification.CheckRef, string) {
	t.Helper()
	var (
		id    uuid.UUID
		state string
	)
	if err := f.pool.QueryRow(context.Background(),
		`SELECT check_id, state FROM verification_checks WHERE supersedes_check_id = $1`, ref.CheckID).Scan(&id, &state); err != nil {
		t.Fatalf("find the retry of %s: %v", ref.CheckID, err)
	}
	return verification.CheckRef{TenantID: ref.TenantID, CheckID: id}, state
}

// ---------------------------------------------------------------- happy path

func TestTheWorkerClaimsCallsAndRecords(t *testing.T) {
	provider := passing("prov-docs")
	f := newWorkerFixture(t, provider, 5*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 3)

	if err := f.worker.Run(context.Background(), ref); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if state, lease := f.checkState(t, ref); state != "COMPLETED" || lease != nil {
		t.Fatalf("check is %s with lease %v, want COMPLETED and released", state, lease)
	}
	if n := f.evidenceCount(t, "check_id = $2", ref.CheckID); n != 1 {
		t.Fatalf("%d evidence records, want 1", n)
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("the provider was called %d times", provider.calls.Load())
	}
}

func TestTheWorkerRunsFromTheRealOutbox(t *testing.T) {
	// Scheduling queues an outbox message in the same transaction; an outbox
	// worker carrying the check handler turns it into evidence. No step is
	// wired by hand.
	provider := passing("prov-docs")
	f := newWorkerFixture(t, provider, 5*time.Second)

	ref := f.scheduleFor(t, provider.ID(), 3)

	// The development database is shared, and other packages' tests run beside
	// this one, leaving their own unpublished check messages. The outbox claims
	// oldest first — correctly — so this worker claims for this tenant alone,
	// exactly as a deployment's worker does for the tenants it serves.
	ob, err := outbox.NewWorker(f.pool, outbox.Config{
		Name: "check-worker-" + uuid.NewString(), Tenants: []uuid.UUID{f.tenantID},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, map[string]outbox.Handler{verification.CheckTopic: f.worker.Handler()})
	if err != nil {
		t.Fatalf("outbox.NewWorker: %v", err)
	}

	// Drain: the claim and completion publish further check messages, which
	// the handler must recognise as not-work.
	for range 10 {
		n, err := ob.RunOnce(context.Background())
		if err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
		if n == 0 {
			break
		}
	}

	if state, _ := f.checkState(t, ref); state != "COMPLETED" {
		t.Fatalf("check is %s after the outbox drained", state)
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("the provider was called %d times; follow-on messages must not re-run the check", provider.calls.Load())
	}
}

func TestRedeliveringAFinishedChecksRequestDoesNotCallTheProviderAgain(t *testing.T) {
	provider := passing("prov-docs")
	f := newWorkerFixture(t, provider, 5*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 3)

	for range 3 {
		if err := f.worker.Run(context.Background(), ref); err != nil {
			t.Fatalf("Run: %v", err)
		}
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("the provider was called %d times across redeliveries", provider.calls.Load())
	}
}

func TestTwoWorkersRacingOneCheckCallTheProviderOnce(t *testing.T) {
	provider := passing("prov-docs")
	f := newWorkerFixture(t, provider, 5*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 3)

	set, _ := verification.NewProviderSet(provider)
	other, err := verification.NewCheckWorker(f.checks, set, f.app, f.pool, verification.WorkerConfig{
		Name: "worker-b", Timeout: 5 * time.Second, Lease: 35 * time.Second,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewCheckWorker: %v", err)
	}

	var wg sync.WaitGroup
	for _, w := range []*verification.CheckWorker{f.worker, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := w.Run(context.Background(), ref); err != nil {
				t.Errorf("Run: %v", err)
			}
		}()
	}
	wg.Wait()

	if provider.calls.Load() != 1 {
		t.Fatalf("two workers made %d provider calls for one check", provider.calls.Load())
	}
	if n := f.evidenceCount(t, "check_id = $2", ref.CheckID); n != 1 {
		t.Fatalf("%d evidence records", n)
	}
}

// ---------------------------------------------------------------- failures

func TestATransientProviderErrorSchedulesANewAttempt(t *testing.T) {
	provider := &fakeProvider{id: "prov-flaky"}
	provider.behave = func(context.Context) (verification.Finding, error) {
		return verification.Finding{}, errors.New("upstream returned 503 for customer 12345")
	}
	f := newWorkerFixture(t, provider, 5*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 3)

	if err := f.worker.Run(context.Background(), ref); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if state, _ := f.checkState(t, ref); state != "ERRORED" {
		t.Fatalf("check is %s after a transient error", state)
	}
	if _, state := f.retryOf(t, ref); state != "REQUESTED" {
		t.Fatalf("the retry is %s, want REQUESTED", state)
	}

	// The provider's error text is not stored: it is written by someone else
	// and could carry anything, including the value it failed on.
	var code string
	if err := f.pool.QueryRow(context.Background(),
		`SELECT last_error_code FROM verification_checks WHERE check_id = $1`, ref.CheckID).Scan(&code); err != nil {
		t.Fatalf("read: %v", err)
	}
	if code != "PROVIDER_ERROR" {
		t.Fatalf("the stored error is %q; provider text must be reduced to a code", code)
	}
}

func TestAPermanentProviderErrorExhaustsImmediately(t *testing.T) {
	provider := &fakeProvider{id: "prov-misconfigured"}
	provider.behave = func(context.Context) (verification.Finding, error) {
		return verification.Finding{}, verification.Permanent(errors.New("401 unauthorised"))
	}
	f := newWorkerFixture(t, provider, 5*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 5)

	if err := f.worker.Run(context.Background(), ref); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n := f.evidenceCount(t, "check_id IS NULL AND result = 'UNKNOWN'"); n != 1 {
		t.Fatalf("%d exhaustion records after a permanent error, want 1", n)
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("a permanent error was retried: %d calls", provider.calls.Load())
	}
}

func TestAProviderTimeoutIsRecordedAsATimeoutAndRetried(t *testing.T) {
	provider := &fakeProvider{id: "prov-slow"}
	provider.behave = func(ctx context.Context) (verification.Finding, error) {
		<-ctx.Done()
		return verification.Finding{}, ctx.Err()
	}
	f := newWorkerFixture(t, provider, 100*time.Millisecond)
	ref := f.scheduleFor(t, provider.ID(), 3)

	if err := f.worker.Run(context.Background(), ref); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if state, _ := f.checkState(t, ref); state != "TIMED_OUT" {
		t.Fatalf("check is %s after the provider deadline passed", state)
	}
	if _, state := f.retryOf(t, ref); state != "REQUESTED" {
		t.Fatalf("no retry was scheduled after a timeout")
	}
}

func TestAnUnconfiguredProviderExhaustsRatherThanLooping(t *testing.T) {
	f := newWorkerFixture(t, passing("prov-docs"), 5*time.Second)
	ref := f.scheduleFor(t, "prov-nobody-deployed", 5)

	if err := f.worker.Run(context.Background(), ref); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n := f.evidenceCount(t, "check_id IS NULL AND result = 'UNKNOWN'"); n != 1 {
		t.Fatalf("an unconfigured provider left %d exhaustion records, want 1", n)
	}
}

// ---------------------------------------------------------------- crash and late results

// T-FR-11 (F11): a worker that dies holding a lease leaves the attempt TIMED_OUT
// and a replacement that a live worker completes, with no operator involved.
func TestAWorkerCrashIsRecoveredByTheSweeper(t *testing.T) {
	// A worker claims a check and dies. Without the sweeper the check would sit
	// IN_PROGRESS forever and its session would never advance.
	provider := passing("prov-docs")
	f := newWorkerFixture(t, provider, 5*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 3)

	if err := f.checks.Claim(context.Background(), ref, "worker-that-died", time.Minute, uuid.NewString()); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	f.expireLease(t, ref)

	n, err := f.sweeper.Sweep(context.Background())
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if n < 1 {
		t.Fatal("the sweeper found no expired lease")
	}

	if state, _ := f.checkState(t, ref); state != "TIMED_OUT" {
		t.Fatalf("the abandoned attempt is %s, want TIMED_OUT", state)
	}
	retry, state := f.retryOf(t, ref)
	if state != "REQUESTED" {
		t.Fatalf("the replacement attempt is %s", state)
	}

	// And the replacement is real work a live worker completes.
	if err := f.worker.Run(context.Background(), retry); err != nil {
		t.Fatalf("Run on the retry: %v", err)
	}
	if s, _ := f.checkState(t, retry); s != "COMPLETED" {
		t.Fatalf("the replacement attempt is %s after a live worker ran it", s)
	}
}

func TestTheSweeperLeavesLiveLeasesAlone(t *testing.T) {
	provider := passing("prov-docs")
	f := newWorkerFixture(t, provider, 5*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 3)

	if err := f.checks.Claim(context.Background(), ref, "worker-busy", time.Hour, uuid.NewString()); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if _, err := f.sweeper.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if state, _ := f.checkState(t, ref); state != "IN_PROGRESS" {
		t.Fatalf("the sweeper timed out a live lease: %s", state)
	}
}

// T-FR-12 (F12): a provider answering after the check is terminal is discarded
// and recorded as LATE_RESULT_DISCARDED, never written as a finding.
func TestALateResultIsDiscardedAndAudited(t *testing.T) {
	// The provider answers after the lease expired and the sweeper already
	// replaced the attempt. Accepting it would give one subject two findings
	// from two attempts.
	release := make(chan struct{})
	started := make(chan struct{})
	provider := &fakeProvider{id: "prov-frozen"}
	provider.behave = func(context.Context) (verification.Finding, error) {
		close(started)
		<-release
		d := sha256.Sum256([]byte("late"))
		return verification.Finding{
			Result: verification.ResultPass, Provenance: provider.Provenance(), InputDigest: d[:],
			ObservedAt: time.Now().Add(-time.Second), ValidFor: time.Hour,
		}, nil
	}
	f := newWorkerFixture(t, provider, 10*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 3)

	done := make(chan error, 1)
	go func() { done <- f.worker.Run(context.Background(), ref) }()

	<-started
	// While the worker is frozen mid-call, its lease runs out and the sweeper
	// times the attempt out.
	f.expireLease(t, ref)
	if _, err := f.sweeper.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	close(release)

	if err := <-done; err != nil {
		t.Fatalf("a late result made the worker fail rather than discard it: %v", err)
	}

	if state, _ := f.checkState(t, ref); state != "TIMED_OUT" {
		t.Fatalf("the late result changed the timed-out attempt to %s", state)
	}
	if n := f.evidenceCount(t, "check_id = $2", ref.CheckID); n != 0 {
		t.Fatalf("%d evidence records from a discarded late result", n)
	}

	var discarded int
	if err := f.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM audit_records
		 WHERE tenant_id = $1 AND audit_type = $2 AND target_id = $3 AND outcome = 'DENIED'`,
		f.tenantID, verification.AuditLateResultDiscarded, ref.CheckID.String()).Scan(&discarded); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if discarded != 1 {
		t.Fatalf("%d LATE_RESULT_DISCARDED records, want 1; a silently discarded result hides a provider that is routinely late", discarded)
	}

	// The discard is on the same chain, which still verifies.
	if err := verifyTenantChain(t, f.fixture); err != nil {
		t.Fatalf("chain does not verify after a discard: %v", err)
	}
}

func TestALeasedCompletionIsRefusedOnceTheLeaseHasRunOut(t *testing.T) {
	provider := passing("prov-docs")
	f := newWorkerFixture(t, provider, 5*time.Second)
	ref := f.scheduleFor(t, provider.ID(), 3)

	if err := f.checks.Claim(context.Background(), ref, "worker-a", time.Minute, uuid.NewString()); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	f.expireLease(t, ref)

	d := sha256.Sum256([]byte("x"))
	_, err := f.checks.CompleteLeased(context.Background(), ref, "worker-a", verification.Finding{
		Result: verification.ResultPass, Provenance: provider.Provenance(), InputDigest: d[:],
		ObservedAt: time.Now(), ValidFor: time.Hour,
	}, uuid.NewString())
	if err == nil {
		t.Fatal("a completion was accepted from a worker whose lease had expired")
	}

	// Nor may a different worker complete a check it never leased.
	ref2 := f.scheduleFor(t, provider.ID(), 3)
	if err := f.checks.Claim(context.Background(), ref2, "worker-a", time.Minute, uuid.NewString()); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	_, err = f.checks.CompleteLeased(context.Background(), ref2, "worker-impostor", verification.Finding{
		Result: verification.ResultPass, Provenance: provider.Provenance(), InputDigest: d[:],
		ObservedAt: time.Now(), ValidFor: time.Hour,
	}, uuid.NewString())
	if err == nil {
		t.Fatal("a worker completed a check leased to another worker")
	}
}

func TestTheWorkerRefusesALeaseShorterThanItsTimeout(t *testing.T) {
	f := newChecksFixture(t)
	set, _ := verification.NewProviderSet(passing("p"))
	app, _ := applier.New(f.pool, keyring(t))

	_, err := verification.NewCheckWorker(f.checks, set, app, f.pool, verification.WorkerConfig{
		Name: "w", Timeout: time.Minute, Lease: 30 * time.Second,
	})
	if err == nil {
		t.Fatal("a worker was built whose lease expires before its provider call can finish")
	}
}

func TestProviderSetsRefuseDuplicateIDs(t *testing.T) {
	if _, err := verification.NewProviderSet(passing("same"), passing("same")); err == nil {
		t.Fatal("two providers with one id were accepted")
	}
}
