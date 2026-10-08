package verification

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Checks runs check attempts and records what they find.
//
// Every operation here that touches more than one aggregate runs as a single
// applier unit: a completed check and its evidence, a failed attempt and the
// attempt that replaces it, a final failure and the exhaustion record. None of
// those pairs may exist half-written (docs/phase-1/10-state-machines.md §30.5).
type Checks struct {
	app  *applier.Applier
	db   Reader
	keys *digest.Keyring
	// actorID is the pseudonymous service identity recorded on transitions.
	actorID string
}

// Reader is the read side the service needs outside a unit.
type Reader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// NewChecks builds the service.
func NewChecks(app *applier.Applier, db Reader, keys *digest.Keyring, actorID string) (*Checks, error) {
	if app == nil || db == nil || keys == nil {
		return nil, errors.New("verification: checks need an applier, a database and a keyring")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("verification: checks need a service identity to record")
	}
	return &Checks{app: app, db: db, keys: keys, actorID: actorID}, nil
}

// CheckRef identifies a check and its tenant.
type CheckRef struct {
	TenantID uuid.UUID
	CheckID  uuid.UUID
}

// ScheduleRequest describes a first attempt.
type ScheduleRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	CheckType     EvidenceType
	SubjectRef    string
	ProviderID    string
	AttemptCap    int
	// CommandID makes scheduling replay-safe. The orchestrator derives it from
	// the session, stage and check type, so a re-run stage schedules nothing new.
	CommandID string
}

// Schedule creates the first attempt of a check, queued for a worker.
func (c *Checks) Schedule(ctx context.Context, req ScheduleRequest) (CheckRef, error) {
	if req.AttemptCap <= 0 {
		return CheckRef{}, errors.New("verification: an attempt cap is required")
	}
	if strings.TrimSpace(req.SubjectRef) == "" || strings.TrimSpace(req.ProviderID) == "" {
		return CheckRef{}, errors.New("verification: a check needs a subject and a provider")
	}

	checkID := uuid.Must(uuid.NewV7())
	res, err := applier.Create(ctx, c.app, c.checkCreation(checkCreation{
		checkID:    checkID,
		tenantID:   req.TenantID,
		instID:     req.InstitutionID,
		sessionID:  req.SessionID,
		checkType:  req.CheckType,
		subjectRef: req.SubjectRef,
		providerID: req.ProviderID,
		attemptNo:  1,
		attemptCap: req.AttemptCap,
		commandID:  req.CommandID,
	}))
	if err != nil {
		return CheckRef{}, err
	}
	// On a replay this is the attempt the original run created, not checkID.
	return CheckRef{TenantID: req.TenantID, CheckID: res.AggregateID}, nil
}

// Claim leases a requested check to a worker.
func (c *Checks) Claim(ctx context.Context, ref CheckRef, worker string, lease time.Duration, commandID string) error {
	if lease <= 0 {
		return errors.New("verification: a lease must be positive")
	}
	_, err := applier.Apply(ctx, c.app, applier.Change[CheckState]{
		Machine:  CheckMachine,
		Table:    "verification_checks",
		IDColumn: "check_id",
		ID:       ref.CheckID,
		TenantID: ref.TenantID,
		Command:  c.command(TriggerClaimCheck, commandID),
		Columns:  map[string]any{"leased_by": worker},
		// The lease is computed by PostgreSQL, not by this process (§30.0 rule
		// 6). The sweeper compares it with the database's now(); computing it
		// here would let clock skew between the two expire leases early or late.
		Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[CheckState]) error {
			_, err := tx.Exec(ctx,
				`UPDATE verification_checks SET lease_until = now() + make_interval(secs => $2) WHERE check_id = $1`,
				ref.CheckID, lease.Seconds())
			return err
		},
	})
	return err
}

// Complete records a finding for a claimed check.
//
// The check becomes COMPLETED and exactly one evidence record is created, in
// one unit. Any ACTIVE evidence from an earlier attempt at the same check is
// superseded in the same unit, so there is never a moment when two findings
// for one subject are both live.
func (c *Checks) Complete(ctx context.Context, ref CheckRef, finding Finding, commandID string) (uuid.UUID, error) {
	return c.complete(ctx, ref, finding, commandID, "")
}

// ReasonLeaseNotHeld is the precondition a late worker result fails.
const ReasonLeaseNotHeld = "LEASE_NOT_HELD"

// CompleteLeased records a finding from a worker, but only while that worker
// still holds the check's lease (§30.5).
//
// A worker whose lease has run out may already have been timed out and
// replaced by a new attempt. Accepting its result would give one subject two
// findings from two attempts, so it is refused with PRECONDITION_FAILED
// (LEASE_NOT_HELD) and the caller treats it as a late result.
func (c *Checks) CompleteLeased(ctx context.Context, ref CheckRef, worker string, finding Finding, commandID string) (uuid.UUID, error) {
	if strings.TrimSpace(worker) == "" {
		return uuid.Nil, errors.New("verification: a leased completion needs the worker's identity")
	}
	return c.complete(ctx, ref, finding, commandID, worker)
}

func (c *Checks) complete(ctx context.Context, ref CheckRef, finding Finding, commandID, leaseHolder string) (uuid.UUID, error) {
	chk, err := c.load(ctx, ref)
	if err != nil {
		return uuid.Nil, err
	}
	if err := finding.validate(chk.checkType); err != nil {
		return uuid.Nil, err
	}

	evidenceContext, err := ContextFor(chk.sessionType, chk.subtype)
	if err != nil {
		return uuid.Nil, err
	}
	keyed, _, err := c.keys.Index(chk.institutionID.String(), "evidence_input", finding.InputDigest)
	if err != nil {
		return uuid.Nil, err
	}

	evidenceID := uuid.Must(uuid.NewV7())
	var recorded uuid.UUID

	err = c.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		prior, err := c.priorActiveEvidence(ctx, u.Tx(), chk)
		if err != nil {
			return err
		}

		locks := []applier.LockRef{checkLock(ref)}
		for _, id := range prior {
			locks = append(locks, evidenceLock(ref.TenantID, id))
		}
		if err := u.Lock(ctx, locks...); err != nil {
			return err
		}

		change := applier.Change[CheckState]{
			Machine:  CheckMachine,
			Table:    "verification_checks",
			IDColumn: "check_id",
			ID:       ref.CheckID,
			TenantID: ref.TenantID,
			Command:  c.command(TriggerCompleteCheck, commandID),
			Columns:  map[string]any{"lease_until": nil, "leased_by": nil},
		}
		if leaseHolder != "" {
			change.Guard = func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[CheckState]) error {
				var held bool
				if err := tx.QueryRow(ctx, `
					SELECT leased_by = $2 AND lease_until > now()
					  FROM verification_checks WHERE check_id = $1`,
					ref.CheckID, leaseHolder).Scan(&held); err != nil {
					return fmt.Errorf("verification: read the lease: %w", err)
				}
				if !held {
					return fsm.PreconditionFailed(ReasonLeaseNotHeld,
						"check %s is no longer leased to %s", ref.CheckID, leaseHolder)
				}
				return nil
			}
		}
		res, err := applier.ApplyIn(ctx, u, change)
		if err != nil {
			return err
		}
		if res.Replayed {
			// The whole unit already committed; report the evidence it wrote.
			recorded, err = evidenceForCheck(ctx, u.Tx(), ref.CheckID)
			return err
		}

		checkID := ref.CheckID
		if err := c.recordEvidence(ctx, u, evidenceRecord{
			evidenceID:    evidenceID,
			tenantID:      ref.TenantID,
			institutionID: chk.institutionID,
			sessionID:     chk.sessionID,
			checkID:       &checkID,
			evidenceType:  chk.checkType,
			context:       evidenceContext,
			finding:       finding,
			keyedDigest:   keyed,
			keyVersion:    c.keys.Version(),
			commandID:     commandID + ":evidence",
		}); err != nil {
			return err
		}

		for _, id := range prior {
			if err := c.supersede(ctx, u, ref.TenantID, id, evidenceID, commandID); err != nil {
				return err
			}
		}

		// An UNKNOWN that another attempt might resolve — a capture too poor to
		// read — is tried again while attempts remain (T-FR-04). The UNKNOWN
		// stands as evidence until the next attempt's finding supersedes it,
		// and at the cap it is the final word.
		if retryable(finding) && chk.attemptNo < chk.attemptCap {
			if _, err := applier.CreateIn(ctx, u, c.checkCreation(checkCreation{
				checkID: uuid.Must(uuid.NewV7()), tenantID: ref.TenantID, instID: chk.institutionID,
				sessionID: chk.sessionID, checkType: chk.checkType, subjectRef: chk.subjectRef,
				providerID: chk.providerID, attemptNo: chk.attemptNo + 1, attemptCap: chk.attemptCap,
				supersedes: &checkID, commandID: commandID + ":retry",
			})); err != nil {
				return err
			}
		}
		recorded = evidenceID
		return nil
	})
	return recorded, err
}

// retryableUnknown are the UNKNOWN reasons a further attempt can change. A low
// quality capture may be read on a second try; a score between thresholds or
// an unavailable list will say the same again, and retrying it would only
// spend attempts.
var retryableUnknown = map[string]bool{ReasonLowQuality: true}

func retryable(f Finding) bool {
	if f.Result != ResultUnknown {
		return false
	}
	for _, r := range f.ReasonCodes {
		if retryableUnknown[r] {
			return true
		}
	}
	return false
}

// Failure describes an attempt that produced no finding.
type Failure struct {
	// TimedOut distinguishes a timeout or lost lease from any other error.
	TimedOut bool
	// ErrorCode is a short, data-free code for the log and the check row.
	ErrorCode string
	// Permanent means retrying cannot help: an authentication or configuration
	// fault. It goes straight to exhaustion rather than burning attempts.
	Permanent bool
	// Provenance names the provider that failed, for the exhaustion record.
	Provenance Provenance
}

// FailOutcome reports what a failure led to.
type FailOutcome struct {
	// NextAttempt is the replacement attempt, when one was scheduled.
	NextAttempt *CheckRef
	// ExhaustionEvidence is the UNKNOWN record, when attempts ran out.
	ExhaustionEvidence *uuid.UUID
}

// Fail ends a claimed attempt without a finding.
//
// Below the attempt cap the attempt is replaced by a new one pointing back at
// it; at the cap, or for a permanent failure, the core writes an UNKNOWN
// finding instead. Either way the session is never left waiting on a check
// that will not come back, and "the provider was unreachable" is never
// recorded as a finding about the customer.
func (c *Checks) Fail(ctx context.Context, ref CheckRef, failure Failure, commandID string) (FailOutcome, error) {
	chk, err := c.load(ctx, ref)
	if err != nil {
		return FailOutcome{}, err
	}

	exhausted := failure.Permanent || chk.attemptNo >= chk.attemptCap
	if exhausted {
		if err := failure.Provenance.Validate(chk.checkType); err != nil {
			return FailOutcome{}, fmt.Errorf("verification: the exhaustion record needs the failing provider: %w", err)
		}
	}

	trigger := TriggerErrorCheck
	if failure.TimedOut {
		trigger = TriggerTimeOutCheck
	}

	var outcome FailOutcome
	nextID := uuid.Must(uuid.NewV7())
	exhaustionID := uuid.Must(uuid.NewV7())

	err = c.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		outcome = FailOutcome{}
		if err := u.Lock(ctx, checkLock(ref)); err != nil {
			return err
		}

		res, err := applier.ApplyIn(ctx, u, applier.Change[CheckState]{
			Machine:  CheckMachine,
			Table:    "verification_checks",
			IDColumn: "check_id",
			ID:       ref.CheckID,
			TenantID: ref.TenantID,
			Command:  c.command(trigger, commandID),
			Columns: map[string]any{
				"lease_until":     nil,
				"leased_by":       nil,
				"last_error_code": nullable(failure.ErrorCode),
			},
		})
		if err != nil {
			return err
		}
		if res.Replayed {
			// The unit already committed. Report what it produced rather than
			// an empty outcome, so a retried caller can carry on.
			return replayedFailure(ctx, u.Tx(), ref, &outcome)
		}

		if !exhausted {
			if _, err := applier.CreateIn(ctx, u, c.checkCreation(checkCreation{
				checkID:    nextID,
				tenantID:   ref.TenantID,
				instID:     chk.institutionID,
				sessionID:  chk.sessionID,
				checkType:  chk.checkType,
				subjectRef: chk.subjectRef,
				providerID: chk.providerID,
				attemptNo:  chk.attemptNo + 1,
				attemptCap: chk.attemptCap,
				supersedes: &ref.CheckID,
				commandID:  commandID + ":retry",
			})); err != nil {
				return err
			}
			outcome.NextAttempt = &CheckRef{TenantID: ref.TenantID, CheckID: nextID}
			return nil
		}

		evidenceContext, err := ContextFor(chk.sessionType, chk.subtype)
		if err != nil {
			return err
		}

		// Nothing was evaluated, so the input digest is over a description of
		// what was attempted. Deterministic, so a replay produces the same one.
		described := sha256.Sum256([]byte(fmt.Sprintf("ukyc/exhausted/v1|%s|%s|%s",
			chk.sessionID, chk.checkType, chk.subjectRef)))
		keyed, _, err := c.keys.Index(chk.institutionID.String(), "evidence_input", described[:])
		if err != nil {
			return err
		}

		reason := ReasonProviderUnavailable
		if failure.Permanent {
			reason = ReasonProviderRejectedRequest
		}

		if err := c.recordEvidence(ctx, u, evidenceRecord{
			evidenceID:    exhaustionID,
			tenantID:      ref.TenantID,
			institutionID: chk.institutionID,
			sessionID:     chk.sessionID,
			checkID:       nil, // the core wrote this, not an attempt
			evidenceType:  chk.checkType,
			context:       evidenceContext,
			finding: Finding{
				Result:      ResultUnknown,
				ReasonCodes: []string{reason},
				Provenance:  failure.Provenance,
				ObservedAt:  time.Now(),
				ValidFor:    24 * time.Hour,
			},
			keyedDigest: keyed,
			keyVersion:  c.keys.Version(),
			commandID:   commandID + ":exhausted",
		}); err != nil {
			return err
		}
		outcome.ExhaustionEvidence = &exhaustionID
		return nil
	})
	return outcome, err
}

// ---------------------------------------------------------------- internals

type checkRow struct {
	sessionID     uuid.UUID
	institutionID uuid.UUID
	sessionType   string
	subtype       string
	checkType     EvidenceType
	subjectRef    string
	providerID    string
	attemptNo     int
	attemptCap    int
}

func (c *Checks) load(ctx context.Context, ref CheckRef) (checkRow, error) {
	const q = `
		SELECT k.session_id, s.institution_id, s.session_type, s.subtype, k.check_type,
		       k.subject_ref, k.provider_id, k.attempt_no, k.attempt_cap
		  FROM verification_checks k
		  JOIN verification_sessions s ON s.session_id = k.session_id
		 WHERE k.check_id = $1 AND k.tenant_id = $2`

	var r checkRow
	var checkType string
	switch err := c.db.QueryRow(ctx, q, ref.CheckID, ref.TenantID).Scan(
		&r.sessionID, &r.institutionID, &r.sessionType, &r.subtype, &checkType,
		&r.subjectRef, &r.providerID, &r.attemptNo, &r.attemptCap); {
	case errors.Is(err, pgx.ErrNoRows):
		// Another tenant's check reads as absent, the same as a missing one.
		return checkRow{}, fsm.NotFound("check %s does not exist", ref.CheckID)
	case err != nil:
		return checkRow{}, fmt.Errorf("verification: load check: %w", err)
	}
	r.checkType = EvidenceType(checkType)
	return r, nil
}

type checkCreation struct {
	checkID    uuid.UUID
	tenantID   uuid.UUID
	instID     uuid.UUID
	sessionID  uuid.UUID
	checkType  EvidenceType
	subjectRef string
	providerID string
	attemptNo  int
	attemptCap int
	supersedes *uuid.UUID
	commandID  string
}

func (c *Checks) checkCreation(cc checkCreation) applier.Creation[CheckState] {
	return applier.Creation[CheckState]{
		Machine:       CheckMachine,
		Table:         "verification_checks",
		IDColumn:      "check_id",
		ID:            cc.checkID,
		TenantID:      cc.tenantID,
		InstitutionID: &cc.instID,
		Command: c.commandWith(TriggerScheduleCheck, cc.commandID, map[string]any{
			"session_id": cc.sessionID.String(),
			"check_type": string(cc.checkType),
			"attempt_no": cc.attemptNo,
		}),
		Insert: func(ctx context.Context, tx pgx.Tx, state CheckState) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO verification_checks (
					check_id, tenant_id, session_id, check_type, subject_ref,
					attempt_no, attempt_cap, supersedes_check_id, state, provider_id
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				cc.checkID, cc.tenantID, cc.sessionID, string(cc.checkType), cc.subjectRef,
				cc.attemptNo, cc.attemptCap, cc.supersedes, string(state), cc.providerID)
			return err
		},
	}
}

type evidenceRecord struct {
	evidenceID    uuid.UUID
	tenantID      uuid.UUID
	institutionID uuid.UUID
	sessionID     uuid.UUID
	// transferID is set, and sessionID zero, for a credential transfer's evidence.
	transferID   *uuid.UUID
	checkID      *uuid.UUID
	evidenceType EvidenceType
	context      string
	finding      Finding
	keyedDigest  []byte
	keyVersion   int
	commandID    string
}

func (c *Checks) recordEvidence(ctx context.Context, u *applier.Unit, e evidenceRecord) error {
	signals := e.finding.Signals
	if signals == nil {
		signals = map[string]any{}
	}
	signalsJSON, err := json.Marshal(signals)
	if err != nil {
		return fmt.Errorf("verification: encode signals: %w", err)
	}
	reasons := e.finding.ReasonCodes
	if reasons == nil {
		reasons = []string{}
	}
	validUntil := e.finding.ObservedAt.Add(e.finding.ValidFor)
	p := e.finding.Provenance
	var session any
	owner := map[string]any{}
	if e.transferID == nil {
		session = e.sessionID
		owner["session_id"] = e.sessionID.String()
	} else {
		owner["transfer_session_id"] = e.transferID.String()
	}
	owner["evidence_type"], owner["result"], owner["provider_class"] = string(e.evidenceType), string(e.finding.Result), string(p.ProviderClass)

	_, err = applier.CreateIn(ctx, u, applier.Creation[EvidenceState]{
		Machine:       EvidenceMachine,
		Table:         "evidence",
		IDColumn:      "evidence_id",
		ID:            e.evidenceID,
		TenantID:      e.tenantID,
		InstitutionID: &e.institutionID,
		Command:       c.commandWith(TriggerRecordEvidence, e.commandID, owner),
		Insert: func(ctx context.Context, tx pgx.Tx, state EvidenceState) error {
			if _, err := tx.Exec(ctx, `
				INSERT INTO evidence (
					evidence_id, tenant_id, institution_id, session_id, check_id,
					evidence_type, context, result, reason_codes, signals, quality,
					provider_id, provider_version, provider_class, model_id, model_version,
					weights_digest, thresholds_version, input_digest, input_digest_key_version,
					capture_id, challenge_id, response_signature_status,
					observed_at, valid_until, state, transfer_session_id
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)`,
				e.evidenceID, e.tenantID, e.institutionID, session, e.checkID,
				string(e.evidenceType), e.context, string(e.finding.Result), reasons, signalsJSON, e.finding.Quality,
				p.ProviderID, p.ProviderVersion, string(p.ProviderClass),
				nullable(p.ModelID), nullable(p.ModelVersion), nullable(p.WeightsDigest),
				p.ThresholdsVersion, e.keyedDigest, e.keyVersion,
				e.finding.CaptureID, e.finding.ChallengeID, nullable(e.finding.ResponseSignatureStatus),
				e.finding.ObservedAt, validUntil, string(state), e.transferID,
			); err != nil {
				return err
			}
			return insertStatusEvent(ctx, tx, e.evidenceID, e.tenantID, EvidenceActive, "", nil, c.actorID)
		},
	})
	return err
}

func (c *Checks) supersede(ctx context.Context, u *applier.Unit, tenantID, evidenceID, by uuid.UUID, commandID string) error {
	res, err := applier.ApplyIn(ctx, u, applier.Change[EvidenceState]{
		Machine:  EvidenceMachine,
		Table:    "evidence",
		IDColumn: "evidence_id",
		ID:       evidenceID,
		TenantID: tenantID,
		Command: c.commandWith(TriggerSupersedeEvidence, commandID+":supersede:"+evidenceID.String(),
			map[string]any{"superseded_by": by.String()}),
	})
	if err != nil {
		return err
	}
	if res.Replayed {
		return nil
	}
	return insertStatusEvent(ctx, u.Tx(), evidenceID, tenantID, EvidenceSuperseded, "NEWER_ATTEMPT", nil, c.actorID)
}

// priorActiveEvidence finds live findings from earlier attempts at the same check.
func (c *Checks) priorActiveEvidence(ctx context.Context, tx pgx.Tx, chk checkRow) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		SELECT e.evidence_id
		  FROM evidence e
		  JOIN verification_checks k ON k.check_id = e.check_id
		 WHERE k.session_id = $1 AND k.check_type = $2 AND k.subject_ref = $3
		   AND k.attempt_no < $4 AND e.state = 'ACTIVE'
		 ORDER BY e.evidence_id`,
		chk.sessionID, string(chk.checkType), chk.subjectRef, chk.attemptNo)
	if err != nil {
		return nil, fmt.Errorf("verification: find earlier evidence: %w", err)
	}
	defer rows.Close()

	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// replayedFailure finds what an already-committed failure produced.
func replayedFailure(ctx context.Context, tx pgx.Tx, ref CheckRef, out *FailOutcome) error {
	var next uuid.UUID
	err := tx.QueryRow(ctx,
		`SELECT check_id FROM verification_checks WHERE supersedes_check_id = $1 AND tenant_id = $2`,
		ref.CheckID, ref.TenantID).Scan(&next)
	switch {
	case err == nil:
		out.NextAttempt = &CheckRef{TenantID: ref.TenantID, CheckID: next}
		return nil
	case !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("verification: find the replacement attempt: %w", err)
	}

	var exhaustion uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT e.evidence_id
		  FROM evidence e
		  JOIN verification_checks k ON k.session_id = e.session_id AND k.check_type = e.evidence_type
		 WHERE k.check_id = $1 AND e.check_id IS NULL AND e.tenant_id = $2`,
		ref.CheckID, ref.TenantID).Scan(&exhaustion)
	if err != nil {
		return fmt.Errorf("verification: find the exhaustion record: %w", err)
	}
	out.ExhaustionEvidence = &exhaustion
	return nil
}

func evidenceForCheck(ctx context.Context, tx pgx.Tx, checkID uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT evidence_id FROM evidence WHERE check_id = $1`, checkID).Scan(&id); err != nil {
		return uuid.Nil, fmt.Errorf("verification: find evidence for a replayed completion: %w", err)
	}
	return id, nil
}

func insertStatusEvent(ctx context.Context, tx pgx.Tx, evidenceID, tenantID uuid.UUID,
	status EvidenceState, reason string, consumedBy *uuid.UUID, actor string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO evidence_status_events (status_event_id, evidence_id, tenant_id, status, reason_code, consumed_by, actor_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		uuid.Must(uuid.NewV7()), evidenceID, tenantID, string(status), nullable(reason), consumedBy, actor)
	if err != nil {
		return fmt.Errorf("verification: record evidence status: %w", err)
	}
	return nil
}

func checkLock(ref CheckRef) applier.LockRef {
	return applier.LockRef{
		Ref:      applier.Ref{TenantID: ref.TenantID, AggregateType: CheckMachine.Name(), ID: ref.CheckID},
		Table:    "verification_checks",
		IDColumn: "check_id",
	}
}

func evidenceLock(tenantID, id uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:      applier.Ref{TenantID: tenantID, AggregateType: EvidenceMachine.Name(), ID: id},
		Table:    "evidence",
		IDColumn: "evidence_id",
	}
}

func (c *Checks) command(trigger fsm.Trigger, commandID string) applier.Command {
	return c.commandWith(trigger, commandID, nil)
}

func (c *Checks) commandWith(trigger fsm.Trigger, commandID string, payload map[string]any) applier.Command {
	return applier.Command{
		Trigger:   trigger,
		Actor:     applier.Actor{Kind: fsm.ActorService, ID: c.actorID},
		CommandID: commandID,
		Payload:   payload,
	}
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
