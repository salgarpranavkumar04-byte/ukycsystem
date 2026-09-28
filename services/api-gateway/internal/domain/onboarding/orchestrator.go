// Package onboarding drives an onboarding session through its stages
// (docs/phase-1/10-state-machines.md §30.4): documents, liveness, identity,
// scoring and decision, and the effects of that decision on the identity block.
//
// Two kinds of work, handled differently.
//
// Moves that the design requires to be atomic are one unit each: a hard-gate
// failure (checks cancelled, NOT_SCORED recorded, REJECTED decided, session
// moved), and scoring (score recorded, decision recorded, session moved).
//
// Work that belongs to other aggregates' own services — scheduling checks,
// moving document records, activating or discarding a block — runs as a
// sequence of idempotent steps with the session transition last. A crash
// leaves the session where it was, and the next Advance repeats the steps
// already done as replays and carries on. That is what "effect failure →
// rollback; stays DECISION_MADE; retried" means here.
package onboarding

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/reuse"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DB is what the orchestrator reads with.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Config tunes an orchestrator.
type Config struct {
	// Env is the deployment environment the gates are evaluated for.
	Env string
	// ActorID is the orchestrator's service identity.
	ActorID string
	// SessionTTL bounds a session from creation to decision.
	SessionTTL time.Duration
	// Routes names the provider for each check type.
	Routes map[verification.EvidenceType]string
	// RiskCategory is the CDD risk category given to a newly verified block.
	// Risk rating is institution-internal and outside Phase 1A.
	RiskCategory identityblock.RiskCategory
	// ScoringTimeout bounds one engine call.
	ScoringTimeout time.Duration
}

// Deps are the services an orchestrator drives.
type Deps struct {
	App       *applier.Applier
	DB        DB
	Checks    *verification.Checks
	Records   *ovd.Records
	Materials *ovd.Materials
	Scorer    *scoring.Scorer
	Decisions *policy.Decisions
	Blocks    *identityblock.Blocks
	Policies  *PolicySet
	// References and Templates enroll a holder's biometric reference at
	// initial KYC, when the holder consented to it (§16). Both are optional:
	// without them, blocks activate with no reference.
	References *biometricref.References
	Templates  biometricref.TemplateExtractor
	// Reuse applies a verified reuse session's effects: the relier's block and
	// its reliance link (§8.5). It lives outside this package because what it
	// touches — a delivery, the reliance graph — is the transfer's and the
	// graph's. Without it a reuse session can be created and decided, and its
	// decision cannot be applied.
	Reuse *reuse.Onboarding
}

// Orchestrator drives onboarding sessions.
type Orchestrator struct {
	Deps
	cfg Config
}

// New builds an orchestrator.
func New(deps Deps, cfg Config) (*Orchestrator, error) {
	if deps.App == nil || deps.DB == nil || deps.Checks == nil || deps.Records == nil || deps.Materials == nil ||
		deps.Scorer == nil || deps.Decisions == nil || deps.Blocks == nil || deps.Policies == nil {
		return nil, errors.New("onboarding: every dependency is required")
	}
	if strings.TrimSpace(cfg.Env) == "" || strings.TrimSpace(cfg.ActorID) == "" {
		return nil, errors.New("onboarding: an environment and a service identity are required")
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 24 * time.Hour
	}
	if cfg.RiskCategory == "" {
		cfg.RiskCategory = identityblock.RiskMedium
	}
	if cfg.ScoringTimeout <= 0 {
		cfg.ScoringTimeout = scoring.DefaultTimeout
	}
	return &Orchestrator{Deps: deps, cfg: cfg}, nil
}

func (o *Orchestrator) service() applier.Actor {
	return applier.Actor{Kind: fsm.ActorService, ID: o.cfg.ActorID}
}

// Reason codes.
const (
	ReasonInstitutionInactive = "INSTITUTION_NOT_ACTIVE"
	ReasonBlockNotRefreshable = "BLOCK_NOT_REFRESHABLE"
	ReasonSubtypeUnsupported  = "SUBTYPE_NOT_SUPPORTED"
	ReasonNoNewEvidence       = "NO_NEW_EVIDENCE_SINCE_SCORE"
	ReasonNotExpired          = "SESSION_NOT_EXPIRED"
	ReasonNoRoute             = "NO_PROVIDER_ROUTE"
)

// CreateRequest opens an onboarding session.
type CreateRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	// Subtype is INITIAL or CDD_REFRESH.
	Subtype string
	// BlockID is the block a CDD refresh refreshes.
	BlockID *uuid.UUID
	// Principal is the institution principal opening the session.
	Principal string
	CommandID string
}

// Created identifies a new session and its block.
type Created struct {
	SessionID uuid.UUID
	BlockID   uuid.UUID
}

// CreateSession opens an ONBOARDING_FULL session under the institution's
// current policy, which it freezes. An INITIAL session provisions its identity
// block in the same unit; a CDD refresh names the block it refreshes.
func (o *Orchestrator) CreateSession(ctx context.Context, req CreateRequest) (Created, error) {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.CommandID == "" || strings.TrimSpace(req.Principal) == "":
		return Created{}, errors.New("onboarding: a session needs a tenant, institution, principal and command")
	case req.Subtype != "INITIAL" && req.Subtype != "CDD_REFRESH":
		return Created{}, fsm.PreconditionFailed(ReasonSubtypeUnsupported, "Phase 1A onboards INITIAL and CDD_REFRESH sessions, not %q", req.Subtype)
	case req.Subtype == "CDD_REFRESH" && req.BlockID == nil:
		return Created{}, errors.New("onboarding: a CDD refresh names the block it refreshes")
	case req.Subtype == "INITIAL" && req.BlockID != nil:
		return Created{}, errors.New("onboarding: an initial session provisions its own block")
	}
	pol, err := o.Policies.Current(req.InstitutionID)
	if err != nil {
		return Created{}, err
	}
	if _, err := pol.Context("ONBOARDING_FULL", req.Subtype); err != nil {
		return Created{}, fsm.PreconditionFailed(ReasonSubtypeUnsupported, "%v", err)
	}

	id := uuid.Must(uuid.NewV7())
	var out Created
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, applier.Creation[verification.State]{
			Machine: verification.Machine, Table: "verification_sessions", IDColumn: "session_id",
			ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Command: applier.Command{
				Trigger: verification.TriggerCreate, Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal},
				CommandID: req.CommandID, PolicyVersion: pol.Version(),
				Payload: map[string]any{"session_type": "ONBOARDING_FULL", "subtype": req.Subtype, "check_plan_version": pol.Version()},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state verification.State) error {
				var active bool
				if err := tx.QueryRow(ctx, `SELECT state = 'ACTIVE' FROM institutions WHERE institution_id = $1 AND tenant_id = $2`,
					req.InstitutionID, req.TenantID).Scan(&active); err != nil || !active {
					return fsm.PreconditionFailed(ReasonInstitutionInactive, "institution %s is not active", req.InstitutionID)
				}
				if req.BlockID != nil {
					var blockState string
					err := tx.QueryRow(ctx, `SELECT state FROM identity_blocks WHERE block_id = $1 AND institution_id = $2 FOR SHARE`,
						*req.BlockID, req.InstitutionID).Scan(&blockState)
					if err != nil || (blockState != "ACTIVE" && blockState != "SUSPENDED") {
						return fsm.PreconditionFailed(ReasonBlockNotRefreshable, "a CDD refresh needs the institution's own ACTIVE or SUSPENDED block")
					}
				}
				_, err := tx.Exec(ctx, `
					INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype, state,
						check_plan_version, created_by, expires_at, block_id)
					VALUES ($1,$2,$3,'ONBOARDING_FULL',$4,$5,$6,$7, now() + make_interval(secs => $8), $9)`,
					id, req.TenantID, req.InstitutionID, req.Subtype, string(state), pol.Version(), req.Principal,
					o.cfg.SessionTTL.Seconds(), req.BlockID)
				if err != nil {
					return fmt.Errorf("onboarding: insert session: %w", err)
				}
				return nil
			},
		})
		if err != nil {
			return err
		}
		out.SessionID = res.AggregateID
		if req.BlockID != nil {
			out.BlockID = *req.BlockID
			return nil
		}
		out.BlockID, err = o.Blocks.ProvisionIn(ctx, u, identityblock.ProvisionRequest{
			TenantID: req.TenantID, InstitutionID: req.InstitutionID, SessionID: res.AggregateID,
			CommandID: req.CommandID + ":block",
		})
		return err
	})
	if err != nil {
		return Created{}, err
	}
	return out, nil
}

// session is a session as the orchestrator reads it.
type session struct {
	id            uuid.UUID
	tenantID      uuid.UUID
	institutionID uuid.UUID
	// sessionType is ONBOARDING_FULL or ONBOARDING_REUSE. Both run through
	// this orchestrator: the stages differ, the decision does not.
	sessionType string
	subtype     string
	// transferID is the delivery a reuse session onboards on.
	transferID  *uuid.UUID
	state       verification.State
	version     int
	blockID     *uuid.UUID
	planVersion string
	createdBy   string
}

func (o *Orchestrator) load(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, tenantID, sessionID uuid.UUID) (session, error) {
	s := session{id: sessionID, tenantID: tenantID}
	var state string
	err := q.QueryRow(ctx, `
		SELECT institution_id, session_type, subtype, state, version, block_id, transfer_session_id,
		       check_plan_version, created_by
		  FROM verification_sessions WHERE session_id = $1 AND tenant_id = $2`, sessionID, tenantID).
		Scan(&s.institutionID, &s.sessionType, &s.subtype, &state, &s.version, &s.blockID, &s.transferID,
			&s.planVersion, &s.createdBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return session{}, fsm.NotFound("session %s does not exist", sessionID)
	}
	if err != nil {
		return session{}, fmt.Errorf("onboarding: load session: %w", err)
	}
	s.state = verification.State(state)
	return s, nil
}

func (o *Orchestrator) policyContext(s session) (*policy.Policy, *policy.Context, error) {
	pol, err := o.Policies.Version(s.institutionID, s.planVersion)
	if err != nil {
		return nil, nil, err
	}
	ctx, err := pol.Context(s.sessionType, s.subtype)
	if err != nil {
		return nil, nil, err
	}
	return pol, ctx, nil
}

func sessionLock(s session) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: s.tenantID, AggregateType: verification.Machine.Name(), ID: s.id},
		Table: "verification_sessions", IDColumn: "session_id",
	}
}

// move applies a session transition inside a unit that has locked the session.
func (o *Orchestrator) move(ctx context.Context, u *applier.Unit, s session, trigger fsm.Trigger, actor applier.Actor, cmd string,
	cols map[string]any, effects applier.Effects[verification.State], reasons ...string) (applier.Result[verification.State], error) {
	return applier.ApplyIn(ctx, u, applier.Change[verification.State]{
		Machine: verification.Machine, Table: "verification_sessions", IDColumn: "session_id",
		ID: s.id, TenantID: s.tenantID, InstitutionID: &s.institutionID,
		Columns: cols, Effects: effects,
		Command: applier.Command{Trigger: trigger, Actor: actor, CommandID: cmd, ReasonCodes: reasons, PolicyVersion: s.planVersion},
	})
}

// step names a session command. The session version is part of it, so a
// session that passes through the same state twice — scoring again after a
// review — issues distinct commands, while a retried step issues the same one.
func step(s session, what string) string {
	return fmt.Sprintf("onboarding:%s:v%d:%s", s.id, s.version, what)
}

// once names a command that happens at most once in a session's life.
func once(s session, what string) string {
	return fmt.Sprintf("onboarding:%s:%s", s.id, what)
}

// raced reports an error that means another run moved the session first.
func raced(err error) bool {
	return fsm.IsCode(err, fsm.CodeConflict) || fsm.IsCode(err, fsm.CodeIllegalTransition)
}
