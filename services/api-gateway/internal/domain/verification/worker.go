package verification

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// CheckTopic is the outbox topic check transitions publish on.
const CheckTopic = "verification_check"

// AuditLateResultDiscarded records a provider result that arrived after its
// check was finished and was thrown away rather than applied (§30.5).
const AuditLateResultDiscarded = "LATE_RESULT_DISCARDED"

// CheckWorker calls providers for scheduled checks.
//
// The division of labour is the point of this type (§30.0 rule 7). Claiming a
// check is a transaction. Calling the provider is not — it is network I/O that
// may take seconds, and holding a transaction open across it would hold row
// locks across it. Recording the result is a new transaction. A worker that
// dies between the three leaves a lease that expires, and the sweeper turns
// the abandoned attempt into a timeout and a fresh attempt.
type CheckWorker struct {
	checks    *Checks
	providers Providers
	app       *applier.Applier
	db        Reader
	name      string
	lease     time.Duration
	timeout   time.Duration
	logger    *slog.Logger
}

// WorkerConfig tunes a worker.
type WorkerConfig struct {
	// Name identifies this worker on leases. Stable across restarts, so a
	// restarted worker can resume a check it still holds.
	Name string
	// Lease is how long a claim holds a check. Longer than Timeout, or the
	// lease can expire while the provider is still legitimately working.
	Lease time.Duration
	// Timeout bounds one provider call.
	Timeout time.Duration
	Logger  *slog.Logger
}

// NewCheckWorker builds a worker.
func NewCheckWorker(checks *Checks, providers Providers, app *applier.Applier, db Reader, cfg WorkerConfig) (*CheckWorker, error) {
	if checks == nil || providers == nil || app == nil || db == nil {
		return nil, errors.New("verification: a worker needs checks, providers, an applier and a database")
	}
	if strings.TrimSpace(cfg.Name) == "" {
		return nil, errors.New("verification: a worker needs a stable name")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Lease <= 0 {
		cfg.Lease = 2 * cfg.Timeout
	}
	if cfg.Lease <= cfg.Timeout {
		// A lease that can expire mid-call turns every slow success into a
		// late result and a duplicate attempt.
		return nil, fmt.Errorf("verification: lease %v must be longer than the provider timeout %v", cfg.Lease, cfg.Timeout)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &CheckWorker{
		checks: checks, providers: providers, app: app, db: db,
		name: cfg.Name, lease: cfg.Lease, timeout: cfg.Timeout, logger: cfg.Logger,
	}, nil
}

// Handler adapts the worker to the outbox.
func (w *CheckWorker) Handler() outbox.Handler {
	return func(ctx context.Context, m outbox.Message) error {
		return w.Handle(ctx, m.TenantID, m.EventID)
	}
}

// Handle processes one check event.
//
// Every check transition publishes on the check topic, but only a newly
// requested attempt is work. The rest are acknowledged and ignored, which also
// makes redelivery of an already-handled message harmless.
func (w *CheckWorker) Handle(ctx context.Context, tenantID, eventID uuid.UUID) error {
	var (
		eventType string
		checkID   uuid.UUID
	)
	err := w.db.QueryRow(ctx,
		`SELECT event_type, aggregate_id FROM domain_events WHERE event_id = $1 AND tenant_id = $2`,
		eventID, tenantID).Scan(&eventType, &checkID)
	if err != nil {
		return fmt.Errorf("verification: read check event: %w", err)
	}
	if eventType != "VerificationCheckRequested" {
		return nil
	}
	return w.Run(ctx, CheckRef{TenantID: tenantID, CheckID: checkID})
}

// Run performs one check end to end: claim, call, record.
func (w *CheckWorker) Run(ctx context.Context, ref CheckRef) error {
	snap, err := w.snapshot(ctx, ref)
	if err != nil {
		return err
	}

	switch {
	case snap.state == CheckRequested:
		// The command id names this worker as well as the check. With the check
		// alone, a rival worker's claim was indistinguishable from a replay of
		// this one's: it came back as a success and both workers called the
		// provider. Named per worker, a rival's claim is a different command and
		// loses; this worker replaying its own claim after a restart is still a
		// replay and resumes.
		if err := w.checks.Claim(ctx, ref, w.name, w.lease, "claim:"+ref.CheckID.String()+":"+w.name); err != nil {
			if fsm.IsCode(err, fsm.CodeIllegalTransition) || fsm.IsCode(err, fsm.CodeConflict) {
				// Another worker got there first. Its job now.
				return nil
			}
			return err
		}
		// Confirm the lease is actually ours before doing any work. A claim that
		// returned success is not proof on its own, and the provider call is the
		// expensive, externally visible part.
		held, err := w.snapshot(ctx, ref)
		if err != nil {
			return err
		}
		if held.state != CheckInProgress || held.leasedBy != w.name {
			return nil
		}
	case snap.state == CheckInProgress && snap.leasedBy == w.name && snap.leaseValid:
		// This worker claimed it before a restart and still holds it: resume.
	default:
		// Finished, cancelled, or someone else's. Nothing to do.
		return nil
	}

	provider, ok := w.providers.Provider(snap.providerID)
	if !ok {
		// No provider for this check is a configuration fault that retrying on
		// this worker cannot fix. Exhaust rather than loop.
		return w.fail(ctx, ref, Failure{
			ErrorCode: "PROVIDER_NOT_CONFIGURED",
			Permanent: true,
			Provenance: Provenance{
				ProviderID: snap.providerID, ProviderVersion: "unconfigured",
				ProviderClass: ClassUnvalidatedModel, ThresholdsVersion: "unconfigured",
				ModelID: "unconfigured", ModelVersion: "unconfigured", WeightsDigest: "unconfigured",
			},
		})
	}

	// The provider call runs outside any transaction, under its own deadline.
	callCtx, cancel := context.WithTimeout(ctx, w.timeout)
	finding, callErr := provider.Evaluate(callCtx, ProviderRequest{
		TenantID:      ref.TenantID,
		InstitutionID: snap.institutionID,
		SessionID:     snap.sessionID,
		CheckID:       ref.CheckID,
		CheckType:     snap.checkType,
		SubjectRef:    snap.subjectRef,
		AttemptNo:     snap.attemptNo,
	})
	deadline := callCtx.Err()
	cancel()

	if ctx.Err() != nil {
		// The worker itself is shutting down. Leave the lease to expire; the
		// sweeper will time the attempt out and schedule another.
		return ctx.Err()
	}

	switch {
	case errors.Is(deadline, context.DeadlineExceeded):
		return w.fail(ctx, ref, Failure{TimedOut: true, ErrorCode: "PROVIDER_TIMEOUT", Provenance: provider.Provenance()})
	case callErr != nil:
		// The error's classification, never its text: a provider's message can
		// echo the subject it was asked about, and logs are a PII-free surface.
		w.logger.WarnContext(ctx, "provider call failed",
			"worker", w.name, "check_id", ref.CheckID, "provider", provider.ID(),
			"error_code", errorCode(callErr), "permanent", IsPermanent(callErr))
		return w.fail(ctx, ref, Failure{
			ErrorCode:  errorCode(callErr),
			Permanent:  IsPermanent(callErr),
			Provenance: provider.Provenance(),
		})
	}

	_, err = w.checks.CompleteLeased(ctx, ref, w.name, finding, "complete:"+ref.CheckID.String())
	if isLateResult(err) {
		return w.discardLate(ctx, ref, provider, err)
	}
	return err
}

// fail records a failed attempt, treating a check that is no longer ours as a
// late result rather than an error.
func (w *CheckWorker) fail(ctx context.Context, ref CheckRef, f Failure) error {
	_, err := w.checks.Fail(ctx, ref, f, "fail:"+ref.CheckID.String())
	if isLateResult(err) {
		return nil
	}
	return err
}

// discardLate throws a result away and says so on the audit chain.
//
// Discarding silently would make a provider that routinely answers after its
// deadline invisible. Recording it makes the pattern something an operator can
// find.
func (w *CheckWorker) discardLate(ctx context.Context, ref CheckRef, provider Provider, cause error) error {
	reason := "CHECK_NOT_IN_PROGRESS"
	if fsm.IsCode(cause, fsm.CodePreconditionFailed) {
		reason = ReasonLeaseNotHeld
	}

	w.logger.InfoContext(ctx, "late provider result discarded",
		"worker", w.name, "check_id", ref.CheckID, "provider", provider.ID(), "reason", reason)

	return w.app.Audit(ctx, applier.AuditEntry{
		TenantID:    ref.TenantID,
		AuditType:   AuditLateResultDiscarded,
		Actor:       applier.Actor{Kind: fsm.ActorService, ID: w.checks.actorID},
		TargetType:  CheckMachine.Name(),
		TargetID:    ref.CheckID.String(),
		Outcome:     audit.OutcomeDenied,
		ReasonCodes: []string{reason},
		Payload: map[string]any{
			"check_id":    ref.CheckID.String(),
			"provider_id": provider.ID(),
			"worker":      w.name,
		},
	})
}

func isLateResult(err error) bool {
	if fsm.IsCode(err, fsm.CodeIllegalTransition) {
		return true
	}
	var kernelErr *fsm.Error
	return errors.As(err, &kernelErr) &&
		kernelErr.Code == fsm.CodePreconditionFailed && kernelErr.Reason == ReasonLeaseNotHeld
}

// errorCode reduces a provider error to a short, data-free code.
//
// Provider error text is not stored: it is written by someone else, and could
// carry anything — including the value it failed to process.
func errorCode(err error) string {
	if IsPermanent(err) {
		return "PROVIDER_REJECTED_REQUEST"
	}
	return "PROVIDER_ERROR"
}

type checkSnapshot struct {
	state         CheckState
	leasedBy      string
	leaseValid    bool
	providerID    string
	sessionID     uuid.UUID
	institutionID uuid.UUID
	checkType     EvidenceType
	subjectRef    string
	attemptNo     int
}

func (w *CheckWorker) snapshot(ctx context.Context, ref CheckRef) (checkSnapshot, error) {
	var (
		s         checkSnapshot
		state     string
		leasedBy  *string
		checkType string
	)
	err := w.db.QueryRow(ctx, `
		SELECT k.state, k.leased_by, coalesce(k.lease_until > now(), false), k.provider_id,
		       k.session_id, s.institution_id, k.check_type, k.subject_ref, k.attempt_no
		  FROM verification_checks k
		  JOIN verification_sessions s ON s.session_id = k.session_id
		 WHERE k.check_id = $1 AND k.tenant_id = $2`,
		ref.CheckID, ref.TenantID).Scan(&state, &leasedBy, &s.leaseValid, &s.providerID,
		&s.sessionID, &s.institutionID, &checkType, &s.subjectRef, &s.attemptNo)
	if errors.Is(err, pgx.ErrNoRows) {
		return checkSnapshot{}, fsm.NotFound("check %s does not exist", ref.CheckID)
	}
	if err != nil {
		return checkSnapshot{}, fmt.Errorf("verification: read check: %w", err)
	}
	s.state = CheckState(state)
	s.checkType = EvidenceType(checkType)
	if leasedBy != nil {
		s.leasedBy = *leasedBy
	}
	return s, nil
}

// ---------------------------------------------------------------- sweeper

// LeaseSweeper times out attempts whose worker stopped answering.
//
// Without it, a worker that crashed mid-call would leave its check IN_PROGRESS
// forever, and the session waiting on it would never advance. With it, the
// abandoned attempt becomes TIMED_OUT and a new attempt is scheduled — or, at
// the cap, the core records UNKNOWN.
type LeaseSweeper struct {
	checks    *Checks
	providers Providers
	db        SweepDB
	batch     int
}

// SweepDB is the read side the sweeper needs.
type SweepDB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// NewLeaseSweeper builds a sweeper.
func NewLeaseSweeper(checks *Checks, providers Providers, db SweepDB, batch int) (*LeaseSweeper, error) {
	if checks == nil || providers == nil || db == nil {
		return nil, errors.New("verification: a sweeper needs checks, providers and a database")
	}
	if batch <= 0 {
		batch = 100
	}
	return &LeaseSweeper{checks: checks, providers: providers, db: db, batch: batch}, nil
}

// Sweep times out one batch of expired leases, returning how many it handled.
func (s *LeaseSweeper) Sweep(ctx context.Context) (int, error) {
	rows, err := s.db.Query(ctx, `
		SELECT tenant_id, check_id, provider_id
		  FROM verification_checks
		 WHERE state = 'IN_PROGRESS' AND lease_until <= now()
		 ORDER BY lease_until
		 LIMIT $1`, s.batch)
	if err != nil {
		return 0, fmt.Errorf("verification: find expired leases: %w", err)
	}

	type expired struct {
		ref        CheckRef
		providerID string
	}
	var found []expired
	for rows.Next() {
		var e expired
		if err := rows.Scan(&e.ref.TenantID, &e.ref.CheckID, &e.providerID); err != nil {
			rows.Close()
			return 0, err
		}
		found = append(found, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	handled := 0
	for _, e := range found {
		prov := Provenance{
			ProviderID: e.providerID, ProviderVersion: "unknown", ProviderClass: ClassUnvalidatedModel,
			ThresholdsVersion: "unknown", ModelID: "unknown", ModelVersion: "unknown", WeightsDigest: "unknown",
		}
		if p, ok := s.providers.Provider(e.providerID); ok {
			prov = p.Provenance()
		}

		// The command id names the lease that expired, so two sweepers racing
		// over the same check time it out once.
		_, err := s.checks.Fail(ctx, e.ref, Failure{
			TimedOut: true, ErrorCode: "LEASE_EXPIRED", Provenance: prov,
		}, "sweep:"+e.ref.CheckID.String())
		switch {
		case err == nil:
			handled++
		case isLateResult(err), fsm.IsCode(err, fsm.CodeConflict):
			// The worker answered, or another sweeper got there, meanwhile.
		default:
			return handled, err
		}
	}
	return handled, nil
}
