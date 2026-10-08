package credential

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"ukyc/services/api-gateway/internal/institution"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// The issuance pipeline (04 §14.7; 10 §30.12). A job moves one step at a time,
// each step its own unit, driven by a worker that leases due jobs:
//
//	REQUESTED          assemble: claims, salts, commitments, encrypted
//	                   disclosures, a random status index, the signing object
//	PAYLOAD_ASSEMBLED  dispatch to the institution's own signing agent
//	SIGNATURE_PENDING  the agent's signature, checked against the registry key
//	RECEIPT_PENDING    the trust registry's receipt, then the credential row
//
// Nothing is a credential until the last step inserts it with its signature
// and receipt (invariant I1). A job that fails after its signature exists
// records the digest, so reconciliation expects a signature with no
// credential behind it.

// Reason codes an issuance job fails or is refused with.
const (
	ReasonSessionNotVerified     = "SESSION_NOT_VERIFIED"
	ReasonBlockNotActive         = "BLOCK_NOT_ACTIVE"
	ReasonBlockVersionSuperseded = "BLOCK_VERSION_SUPERSEDED"
	ReasonIssuanceNotConfigured  = "ISSUANCE_NOT_CONFIGURED"
	ReasonIssuerCannotIssue      = "ISSUER_CANNOT_ISSUE"
	ReasonNoActiveKey            = "NO_ACTIVE_KEY"
	ReasonKeyEnvMismatch         = "KEY_ENV_MISMATCH"
	ReasonKeyNotActive           = "KEY_NOT_ACTIVE"
	ReasonNoHolderReference      = "NO_HOLDER_REFERENCE"
	ReasonNoPortableClaims       = "NO_PORTABLE_CLAIMS"
	ReasonDocumentUnavailable    = "DOCUMENT_UNAVAILABLE"
	ReasonValidityEmpty          = "VALIDITY_EMPTY"
	ReasonAgentRefused           = "SIGNING_AGENT_REFUSED"
	ReasonAgentUnavailable       = "SIGNING_AGENT_UNAVAILABLE"
	ReasonSignatureInvalid       = "SIGNATURE_INVALID"
	ReasonReceiptRefused         = "RECEIPT_REFUSED"
	ReasonTrustSignerUnavailable = "TRUST_SIGNER_UNAVAILABLE"
	ReasonAssemblyFailed         = "ASSEMBLY_FAILED"
	ReasonBlockCascade           = "BLOCK_NO_LONGER_ACTIVE"
)

// DB is what the issuer reads with.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Policies finds the policy a session was decided under.
type Policies interface {
	Version(institutionID uuid.UUID, version string) (*policy.Policy, error)
}

// ClaimReader decrypts a block version's claims.
type ClaimReader interface {
	ReadClaims(ctx context.Context, tenantID, blockID uuid.UUID, versionNo int, authz keyprovider.DecryptAuthorization) (identityblock.Claims, error)
}

// Signers reaches each institution's own signing agent. A refusal is an
// *AgentRefusal and is not retried; any other error means the agent could not
// be reached, and is.
type Signers interface {
	Sign(ctx context.Context, institutionID uuid.UUID, keyID string, signed []byte, jobID string) (Signature, error)
}

// Signature is an agent's signature and the counter of the signing-log line
// that records it, so reconciliation can find that line.
type Signature struct {
	Bytes        []byte
	AgentCounter int64
}

// AgentRefusal is an agent declining to sign.
type AgentRefusal struct{ Code string }

func (e *AgentRefusal) Error() string {
	return "credential: the signing agent refused (" + e.Code + ")"
}

// Receipter logs a signed credential in the trust registry and returns its
// receipt. A refusal is an fsm precondition failure; anything else is retried.
type Receipter interface {
	LogCredential(ctx context.Context, signed, sig []byte) (trust.Receipt, error)
}

// Options configure an issuer.
type Options struct {
	// Env is the deployment environment every credential is issued in.
	Env string
	// RegistryID is the trust domain whose keys sign and whose log receipts.
	RegistryID string
	ActorID    string
	// Name identifies this worker in leases.
	Name string
	// ListSize is a new status list's size; ListFill is the share of it
	// allocated before a new list opens (08 §25.2: 80%).
	ListSize int
	ListFill float64
	// MaxAttempts bounds retries of a step that cannot reach its agent or the
	// trust signer; BackoffBase doubles per attempt up to BackoffMax. Assembly
	// gets at most AssemblyAttempts (§30.12: WORKER(5)).
	MaxAttempts      int
	AssemblyAttempts int
	BackoffBase      time.Duration
	BackoffMax       time.Duration
	// Lease is how long a worker holds a job it is advancing.
	Lease time.Duration
}

func (o *Options) defaults() {
	if o.ListSize == 0 {
		o.ListSize = portable.MinStatusListSize
	}
	if o.ListFill == 0 {
		o.ListFill = 0.8
	}
	if o.MaxAttempts == 0 {
		// Backing off from 5 s to an hour, about a day of retries (§30.12:
		// WORKER, backoff ≤ 24 h) while an agent or the trust signer is away.
		o.MaxAttempts = 33
	}
	if o.AssemblyAttempts == 0 {
		o.AssemblyAttempts = 5
	}
	if o.BackoffBase == 0 {
		o.BackoffBase = 5 * time.Second
	}
	if o.BackoffMax == 0 {
		o.BackoffMax = time.Hour
	}
	if o.Lease == 0 {
		o.Lease = 2 * time.Minute
	}
}

// Issuer runs issuance jobs.
type Issuer struct {
	app      *applier.Applier
	db       DB
	keys     keyprovider.KeyProvider
	claims   ClaimReader
	policies Policies
	signers  Signers
	receipts Receipter
	opts     Options
	// custody, when set, holds new credentials and their openings (ADR-028).
	custody institution.Store
}

// NewIssuer builds an issuer.
func NewIssuer(app *applier.Applier, db DB, keys keyprovider.KeyProvider, claims ClaimReader, policies Policies,
	signers Signers, receipts Receipter, opts Options) (*Issuer, error) {
	opts.defaults()
	switch {
	case app == nil || db == nil || keys == nil || claims == nil || policies == nil || signers == nil || receipts == nil:
		return nil, errors.New("credential: an issuer needs an applier, a database, keys, claims, policies, signers and receipts")
	case opts.Env != "dev" && opts.Env != "test" && opts.Env != "prod":
		return nil, fmt.Errorf("credential: environment %q", opts.Env)
	case !trust.ValidRegistryID(opts.RegistryID) || strings.TrimSpace(opts.ActorID) == "" || strings.TrimSpace(opts.Name) == "":
		return nil, errors.New("credential: an issuer names its registry, service identity and worker")
	case opts.ListSize < portable.MinStatusListSize || opts.ListSize%4 != 0:
		return nil, fmt.Errorf("credential: a status list holds at least %d entries, in whole bytes", portable.MinStatusListSize)
	case opts.ListFill <= 0 || opts.ListFill > 1:
		return nil, errors.New("credential: the list fill threshold is a share of the list")
	}
	return &Issuer{app: app, db: db, keys: keys, claims: claims, policies: policies, signers: signers, receipts: receipts, opts: opts}, nil
}

func (is *Issuer) service() applier.Actor {
	return applier.Actor{Kind: fsm.ActorService, ID: is.opts.ActorID}
}

// IssueRequest asks for a credential for a VERIFIED session's block version.
type IssueRequest struct {
	TenantID  uuid.UUID
	SessionID uuid.UUID
	CommandID string
	// Actor is the service, or the issuer's principal on an explicit request.
	Actor applier.Actor
}

// Request creates the issuance job for a VERIFIED session's block version,
// under the policy the session was decided by. There is one job per block
// version and policy, so a repeated request returns the job already made.
//
// The request checks the session VERIFIED, its block ACTIVE and its policy one
// that issues. Whether the issuer may issue, has a key and — when policy
// requires it — a holder reference, an institution asking is told at once
// (§30.12: 422 with the reason); the orchestrator's own requests leave them to
// assembly, which checks them again for every job, so an issuance that cannot
// proceed is a FAILED job with its reason rather than a request silently not
// made.
func (is *Issuer) Request(ctx context.Context, req IssueRequest) (uuid.UUID, error) {
	if req.TenantID == uuid.Nil || req.SessionID == uuid.Nil || strings.TrimSpace(req.CommandID) == "" || req.Actor.ID == "" {
		return uuid.Nil, errors.New("credential: an issuance request names its tenant, session, command and actor")
	}
	var (
		institutionID, blockID, decisionID uuid.UUID
		sessionState, blockState, pv       string
		version                            int
	)
	// Another tenant's session reads as absent, as every tenant-owned object does.
	err := is.db.QueryRow(ctx, `SELECT state FROM verification_sessions WHERE session_id = $1 AND tenant_id = $2`,
		req.SessionID, req.TenantID).Scan(&sessionState)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fsm.NotFound("session %s does not exist", req.SessionID)
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("credential: read the session: %w", err)
	}
	err = is.db.QueryRow(ctx, `
		SELECT s.institution_id, s.state, v.block_id, v.version_no, v.source_decision_id, d.policy_version, b.state
		  FROM verification_sessions s
		  JOIN identity_block_versions v ON v.source_session_id = s.session_id AND v.tenant_id = s.tenant_id
		  JOIN identity_blocks b ON b.block_id = v.block_id
		  JOIN decisions d ON d.decision_id = v.source_decision_id
		 WHERE s.session_id = $1 AND s.tenant_id = $2`, req.SessionID, req.TenantID).Scan(
		&institutionID, &sessionState, &blockID, &version, &decisionID, &pv, &blockState)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fsm.PreconditionFailed(ReasonSessionNotVerified, "session %s is %s and produced no block version", req.SessionID, sessionState)
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("credential: read the session's block version: %w", err)
	}
	switch {
	case sessionState != "VERIFIED":
		return uuid.Nil, fsm.PreconditionFailed(ReasonSessionNotVerified, "session %s is %s", req.SessionID, sessionState)
	case blockState != string(identityblock.StateActive):
		return uuid.Nil, fsm.PreconditionFailed(ReasonBlockNotActive, "block %s is %s", blockID, blockState)
	}
	p, err := is.policies.Version(institutionID, pv)
	if err != nil {
		return uuid.Nil, err
	}
	// An issuance section makes the policy issue; issue_credential makes it
	// issue on its own. Without it, the issuer asks (§34.2 C).
	iss, ok := p.Issuance()
	if !ok {
		return uuid.Nil, fsm.PreconditionFailed(ReasonIssuanceNotConfigured, "policy %s does not issue credentials", pv)
	}
	if id, found, err := is.jobFor(ctx, blockID, version, pv); err != nil || found {
		return id, err
	}
	if req.Actor.Kind == fsm.ActorIssuer {
		_, _, _, err := is.canIssue(ctx, job{institution: institutionID, tenant: req.TenantID, block: blockID}, iss.RequireHolderBinding)
		var f *failure
		if errors.As(err, &f) {
			return uuid.Nil, fsm.PreconditionFailed(f.reason, "%s", f.detail)
		}
		if err != nil {
			return uuid.Nil, err
		}
	}

	id := uuid.Must(uuid.NewV7())
	var created uuid.UUID
	err = is.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, applier.Creation[JobState]{
			Machine: JobMachine, Table: "issuance_jobs", IDColumn: "issuance_job_id",
			ID: id, TenantID: req.TenantID, InstitutionID: &institutionID,
			Command: applier.Command{
				Trigger: TriggerRequest, Actor: req.Actor, CommandID: req.CommandID, PolicyVersion: pv,
				Payload: map[string]any{"session_id": req.SessionID.String(), "block_id": blockID.String(), "block_version": version},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state JobState) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO issuance_jobs (issuance_job_id, tenant_id, institution_id, block_id, block_version, session_id,
						decision_id, policy_version, state)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
					id, req.TenantID, institutionID, blockID, version, req.SessionID, decisionID, pv, string(state))
				return err
			},
		})
		created = res.AggregateID
		return err
	})
	if isUnique(err, "issuance_jobs_one_per_block_version") {
		// Another request made it first.
		existing, _, err := is.jobFor(ctx, blockID, version, pv)
		return existing, err
	}
	if err != nil {
		return uuid.Nil, err
	}
	return created, nil
}

// jobFor is the live job for a block version under a policy, if there is one.
// A job that failed or was cancelled is not live: the attempt is over, and a
// request after it is a new attempt rather than a replay of that one.
func (is *Issuer) jobFor(ctx context.Context, blockID uuid.UUID, version int, pv string) (uuid.UUID, bool, error) {
	var id uuid.UUID
	err := is.db.QueryRow(ctx, `
		SELECT issuance_job_id FROM issuance_jobs
		 WHERE block_id = $1 AND block_version = $2 AND policy_version = $3
		   AND state NOT IN ('FAILED', 'CANCELLED')`,
		blockID, version, pv).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("credential: find issuance job: %w", err)
	}
	return id, true, nil
}

// RequestDue requests issuance for VERIFIED sessions whose block version has
// no job yet, under a policy that issues. tenants, when not empty, restricts
// the sweep. It returns how many jobs it created or found.
func (is *Issuer) RequestDue(ctx context.Context, issuing []IssuingPolicy, tenants []uuid.UUID, limit int) (int, error) {
	if len(issuing) == 0 {
		return 0, nil
	}
	insts, versions := make([]uuid.UUID, len(issuing)), make([]string, len(issuing))
	for i, p := range issuing {
		insts[i], versions[i] = p.InstitutionID, p.Version
	}
	var tenantFilter any
	if len(tenants) > 0 {
		tenantFilter = tenants
	}
	rows, err := is.db.Query(ctx, `
		SELECT s.tenant_id, s.session_id
		  FROM verification_sessions s
		  JOIN identity_block_versions v ON v.source_session_id = s.session_id AND v.tenant_id = s.tenant_id
		  JOIN identity_blocks b ON b.block_id = v.block_id AND b.state = 'ACTIVE'
		  JOIN decisions d ON d.decision_id = v.source_decision_id
		 WHERE s.state = 'VERIFIED'
		   AND ($1::uuid[] IS NULL OR s.tenant_id = ANY($1::uuid[]))
		   AND (s.institution_id, d.policy_version) IN (SELECT * FROM unnest($2::uuid[], $3::text[]))
		   AND NOT EXISTS (SELECT 1 FROM issuance_jobs j
		                    WHERE j.block_id = v.block_id AND j.block_version = v.version_no AND j.policy_version = d.policy_version)
		 ORDER BY s.session_id
		 LIMIT $4`, tenantFilter, insts, versions, limit)
	if err != nil {
		return 0, fmt.Errorf("credential: find sessions to issue for: %w", err)
	}
	type due struct{ tenant, session uuid.UUID }
	var found []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.tenant, &d.session); err != nil {
			rows.Close()
			return 0, err
		}
		found = append(found, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var failed error
	for _, d := range found {
		_, err := is.Request(ctx, IssueRequest{TenantID: d.tenant, SessionID: d.session, CommandID: "issue:" + d.session.String(), Actor: is.service()})
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		n++
	}
	return n, failed
}

// IssuingPolicy names a policy version under which credentials are issued.
type IssuingPolicy struct {
	InstitutionID uuid.UUID
	Version       string
}

// job is an issuance job as a step reads it.
type job struct {
	id, tenant, institution, block, session, decision uuid.UUID
	blockVersion                                      int
	policyVersion                                     string
	state                                             JobState
	attempts                                          int
	credentialID, lineageID, supersedes               uuid.UUID
	keyID, statusListID                               string
	signingObject, digest, signature                  []byte
	statusIndex                                       int
	validUntil                                        time.Time
	// holderReference is the reference the credential is bound to, if any.
	holderReference *uuid.UUID
}

func (is *Issuer) load(ctx context.Context, q DB, id uuid.UUID) (job, error) {
	var (
		j                                   job
		state                               string
		credentialID, lineageID, supersedes *uuid.UUID
		keyID, listID                       *string
		index                               *int
		validUntil                          *time.Time
	)
	err := q.QueryRow(ctx, `
		SELECT issuance_job_id, tenant_id, institution_id, block_id, block_version, session_id, decision_id, policy_version,
		       state, attempts, credential_id, lineage_id, supersedes, key_id, signing_object, credential_digest,
		       status_list_id, status_index, valid_until, signature, holder_reference_id
		  FROM issuance_jobs WHERE issuance_job_id = $1`, id).Scan(
		&j.id, &j.tenant, &j.institution, &j.block, &j.blockVersion, &j.session, &j.decision, &j.policyVersion,
		&state, &j.attempts, &credentialID, &lineageID, &supersedes, &keyID, &j.signingObject, &j.digest,
		&listID, &index, &validUntil, &j.signature, &j.holderReference)
	if errors.Is(err, pgx.ErrNoRows) {
		return job{}, fsm.NotFound("issuance job %s does not exist", id)
	}
	if err != nil {
		return job{}, fmt.Errorf("credential: load issuance job: %w", err)
	}
	j.state = JobState(state)
	if credentialID != nil {
		j.credentialID = *credentialID
	}
	if lineageID != nil {
		j.lineageID = *lineageID
	}
	if supersedes != nil {
		j.supersedes = *supersedes
	}
	if keyID != nil {
		j.keyID = *keyID
	}
	if listID != nil {
		j.statusListID = *listID
	}
	if index != nil {
		j.statusIndex = *index
	}
	if validUntil != nil {
		j.validUntil = *validUntil
	}
	return j, nil
}

func jobLock(j job) applier.LockRef {
	return applier.LockRef{Ref: applier.Ref{TenantID: j.tenant, AggregateType: JobMachine.Name(), ID: j.id},
		Table: "issuance_jobs", IDColumn: "issuance_job_id"}
}

// failure ends a job as FAILED with a reason. Any other error from a step is
// retried, within the attempt budget.
type failure struct{ reason, detail string }

func (f *failure) Error() string {
	return "credential: issuance failed (" + f.reason + "): " + f.detail
}

func fail(reason, format string, args ...any) error {
	return &failure{reason: reason, detail: fmt.Sprintf(format, args...)}
}

// RunDue leases due jobs and advances each by one step. It returns how many
// steps completed.
func (is *Issuer) RunDue(ctx context.Context, tenants []uuid.UUID, limit int) (int, error) {
	var tenantFilter any
	if len(tenants) > 0 {
		tenantFilter = tenants
	}
	rows, err := is.db.Query(ctx, `
		UPDATE issuance_jobs j SET leased_until = now() + $1::interval, leased_by = $2
		 WHERE j.issuance_job_id IN (
		       SELECT issuance_job_id FROM issuance_jobs
		        WHERE state IN ('REQUESTED', 'PAYLOAD_ASSEMBLED', 'SIGNATURE_PENDING', 'RECEIPT_PENDING')
		          AND next_attempt_at <= now() AND (leased_until IS NULL OR leased_until < now())
		          AND ($3::uuid[] IS NULL OR tenant_id = ANY($3::uuid[]))
		        ORDER BY next_attempt_at
		        LIMIT $4
		        FOR UPDATE SKIP LOCKED)
		RETURNING j.issuance_job_id`, is.opts.Lease.String(), is.opts.Name, tenantFilter, limit)
	if err != nil {
		return 0, fmt.Errorf("credential: lease due issuance jobs: %w", err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var failed error
	for _, id := range ids {
		if err := is.Advance(ctx, id); err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		n++
	}
	return n, failed
}

// Advance moves a job as far as it can: each step its own unit, until the job
// ends or a step must wait. A step that cannot reach the agent or the trust
// signer is retried with backoff, and fails the job once its attempts are
// spent; a step that finds the issuance cannot proceed fails it at once.
func (is *Issuer) Advance(ctx context.Context, id uuid.UUID) error {
	defer func() {
		// The lease is the worker's, not the job's: release it however the
		// steps ended, so the next attempt is due when its backoff says.
		_, _ = is.db.Exec(context.WithoutCancel(ctx), `
			UPDATE issuance_jobs SET leased_until = NULL, leased_by = NULL WHERE issuance_job_id = $1 AND leased_by = $2`,
			id, is.opts.Name)
	}()
	for range 4 {
		j, err := is.load(ctx, is.db, id)
		if err != nil {
			return err
		}
		var stepErr error
		switch j.state {
		case JobRequested:
			stepErr = is.assemble(ctx, j)
		case JobPayloadAssembled:
			stepErr = is.dispatch(ctx, j)
		case JobSignaturePending:
			stepErr = is.sign(ctx, j)
		case JobReceiptPending:
			stepErr = is.receipt(ctx, j)
		default:
			return nil
		}
		var f *failure
		switch {
		case stepErr == nil:
			continue
		case errors.As(stepErr, &f):
			return is.failJob(ctx, j, f.reason)
		case fsm.IsCode(stepErr, fsm.CodeConflict) || fsm.IsCode(stepErr, fsm.CodeIllegalTransition):
			// Another worker, or a block cascade, moved the job first.
			return nil
		}
		return is.retry(ctx, j, stepErr)
	}
	return nil
}

// exhausted names the reason a job fails when a step's retries run out.
func exhausted(s JobState) string {
	switch s {
	case JobSignaturePending:
		return ReasonAgentUnavailable
	case JobReceiptPending:
		return ReasonTrustSignerUnavailable
	}
	return ReasonAssemblyFailed
}

// retry schedules the job's next attempt, or fails it when the budget is spent.
func (is *Issuer) retry(ctx context.Context, j job, cause error) error {
	budget := is.opts.MaxAttempts
	if j.state == JobRequested {
		budget = min(budget, is.opts.AssemblyAttempts)
	}
	if j.attempts+1 >= budget {
		if err := is.failJob(ctx, j, exhausted(j.state)); err != nil {
			return errors.Join(cause, err)
		}
		return cause
	}
	delay := is.opts.BackoffBase << min(j.attempts, 20)
	if delay <= 0 || delay > is.opts.BackoffMax {
		delay = is.opts.BackoffMax
	}
	if _, err := is.db.Exec(ctx, `
		UPDATE issuance_jobs SET attempts = attempts + 1, next_attempt_at = now() + $2::interval
		 WHERE issuance_job_id = $1 AND state = $3`, j.id, delay.String(), string(j.state)); err != nil {
		return errors.Join(cause, fmt.Errorf("credential: schedule retry: %w", err))
	}
	return cause
}

// failJob ends a job as FAILED: its status index released, its disclosure key
// destroyed, and — if a signature was made — the digest kept for
// reconciliation, which will find that signature in the agent's log with no
// credential behind it.
func (is *Issuer) failJob(ctx context.Context, j job, reason string) error {
	return is.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, jobLock(j)); err != nil {
			return err
		}
		return endJobIn(ctx, u, is.service(), j, TriggerFail, reason, "fail:"+string(j.state)+":"+j.id.String(), nil)
	})
}

// endJobIn fails or cancels a job inside a unit that has locked it. cols are
// set with the state: a signature that arrived with the reason to fail.
func endJobIn(ctx context.Context, u *applier.Unit, actor applier.Actor, j job, trigger fsm.Trigger, reason, commandID string, cols map[string]any) error {
	if cols == nil {
		cols = map[string]any{}
	}
	if trigger == TriggerFail {
		cols["failure_reason"] = reason
	}
	_, err := applier.ApplyIn(ctx, u, applier.Change[JobState]{
		Machine: JobMachine, Table: "issuance_jobs", IDColumn: "issuance_job_id", ID: j.id, TenantID: j.tenant,
		Columns: cols,
		Command: applier.Command{Trigger: trigger, Actor: actor, CommandID: commandID, ReasonCodes: []string{reason}},
		Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[JobState]) error {
			if _, err := tx.Exec(ctx, `
				UPDATE issuance_jobs SET orphan_signature_digest = credential_digest
				 WHERE issuance_job_id = $1 AND signature IS NOT NULL`, j.id); err != nil {
				return fmt.Errorf("credential: record the orphan signature: %w", err)
			}
			return releaseIn(ctx, tx, j.id)
		},
	})
	return err
}

// releaseIn gives back a job's status index and destroys its disclosure key.
// Nothing was published for the index; nothing will ever be disclosed under
// the key.
func releaseIn(ctx context.Context, tx pgx.Tx, jobID uuid.UUID) error {
	var list string
	switch err := tx.QueryRow(ctx, `
		DELETE FROM status_list_allocations WHERE issuance_job_id = $1 RETURNING list_id`, jobID).Scan(&list); {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return fmt.Errorf("credential: release status index: %w", err)
	default:
		if _, err := tx.Exec(ctx, `UPDATE status_lists SET allocated = allocated - 1 WHERE list_id = $1`, list); err != nil {
			return fmt.Errorf("credential: release status index: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE wrapped_deks SET destroyed_at = now(), wrapped_key = ''::bytea
		 WHERE destroyed_at IS NULL AND dek_id = (SELECT dek_id FROM credential_disclosures WHERE issuance_job_id = $1)`, jobID); err != nil {
		return fmt.Errorf("credential: destroy the disclosure key: %w", err)
	}
	return nil
}

func isUnique(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
