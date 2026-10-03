package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DB is what decisions are read with.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Decisions records decisions.
type Decisions struct {
	app *applier.Applier
}

// NewDecisions builds the service.
func NewDecisions(app *applier.Applier) (*Decisions, error) {
	if app == nil {
		return nil, errors.New("policy: decisions need an applier")
	}
	return &Decisions{app: app}, nil
}

// RecordRequest records one decision.
type RecordRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	// SessionID names the verification session a decision is about;
	// TransferSessionID the transfer. Exactly one of them, because a decision
	// is about one thing (§28.5).
	SessionID         uuid.UUID
	TransferSessionID uuid.UUID
	Decision          Decision
	// Actor decided: the orchestrator's service identity for an automated
	// decision, the reviewer's pseudonymous id for a resolution.
	Actor applier.Actor
	// Supersedes is the session's standing MANUAL_REVIEW decision, for a
	// resolution or a re-score decision.
	Supersedes    *uuid.UUID
	CommandID     string
	CorrelationID string
}

// Recorded identifies a stored decision.
type Recorded struct {
	DecisionID uuid.UUID
	// Existing reports that this command had already recorded the decision.
	Existing bool
}

// LockRef names a stored decision for Unit.Lock.
func LockRef(tenantID, decisionID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: Machine.Name(), ID: decisionID},
		Table: "decisions", IDColumn: "decision_id",
	}
}

// Record stores a decision in its own unit.
func (d *Decisions) Record(ctx context.Context, req RecordRequest) (Recorded, error) {
	var out Recorded
	err := d.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if req.Supersedes != nil {
			if err := u.Lock(ctx, LockRef(req.TenantID, *req.Supersedes)); err != nil {
				return err
			}
		}
		var err error
		out, err = d.RecordIn(ctx, u, req)
		return err
	})
	return out, err
}

// RecordIn stores a decision inside a caller's unit, superseding the standing
// decision when one is named.
func (d *Decisions) RecordIn(ctx context.Context, u *applier.Unit, req RecordRequest) (Recorded, error) {
	if err := validateRequest(req); err != nil {
		return Recorded{}, err
	}
	tx := u.Tx()

	// A replay returns what the command recorded, before any check that the
	// recording itself would now fail.
	var prior uuid.UUID
	switch err := tx.QueryRow(ctx, `
		SELECT aggregate_id FROM domain_events
		 WHERE tenant_id = $1 AND aggregate_type = $2 AND causation_id = $3 AND aggregate_version = 1`,
		req.TenantID, Machine.Name(), req.CommandID).Scan(&prior); {
	case err == nil:
		return Recorded{DecisionID: prior, Existing: true}, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return Recorded{}, fmt.Errorf("policy: look up replay: %w", err)
	}

	if req.Supersedes == nil {
		var standing uuid.UUID
		subject, subjectID := req.subject()
		switch err := tx.QueryRow(ctx, `
			SELECT decision_id FROM decisions
			 WHERE tenant_id = $1 AND state = 'FINAL'
			   AND ($3 AND session_id = $2 OR NOT $3 AND transfer_session_id = $2)`,
			req.TenantID, subjectID, subject == "session").Scan(&standing); {
		case err == nil:
			return Recorded{}, fsm.Conflict("%s %s already has decision %s; a new one must supersede it",
				subject, subjectID, standing)
		case !errors.Is(err, pgx.ErrNoRows):
			return Recorded{}, fmt.Errorf("policy: look up standing decision: %w", err)
		}
	}

	id := uuid.Must(uuid.NewV7())
	dec := req.Decision

	if req.Supersedes != nil {
		old := *req.Supersedes
		if _, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "decisions", IDColumn: "decision_id",
			ID: old, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Columns: map[string]any{"superseded_by": id},
			Guard:   supersedable(old, req.SessionID),
			Command: applier.Command{
				Trigger: TriggerSupersede, Actor: req.Actor,
				CommandID: req.CommandID + ":supersede", CorrelationID: req.CorrelationID,
				Payload:       map[string]any{"session_id": req.SessionID.String(), "superseded_by": id.String()},
				PolicyVersion: dec.PolicyVersion,
			},
		}); err != nil {
			return Recorded{}, err
		}
	}

	subject, subjectID := req.subject()
	payload := map[string]any{
		subject + "_id": subjectID.String(),
		"decision_type": string(dec.Type),
		"outcome":       string(dec.Outcome),
		"rule":          string(dec.Rule),
		"basis":         string(dec.Basis),
		"policy_digest": dec.PolicyDigest,
	}
	if dec.ScoreResultID != nil {
		payload["score_result_id"] = dec.ScoreResultID.String()
	}
	if req.Supersedes != nil {
		payload["supersedes"] = req.Supersedes.String()
	}

	gateJSON, err := json.Marshal(dec.GateResults)
	if err != nil {
		return Recorded{}, fmt.Errorf("policy: encode gate results: %w", err)
	}

	res, err := applier.CreateIn(ctx, u, applier.Creation[State]{
		Machine: Machine, Table: "decisions", IDColumn: "decision_id",
		ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
		Command: applier.Command{
			Trigger: TriggerRecord, Actor: req.Actor, CommandID: req.CommandID, CorrelationID: req.CorrelationID,
			Payload: payload, ReasonCodes: dec.ReasonCodes, PolicyVersion: dec.PolicyVersion,
		},
		Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO decisions (decision_id, tenant_id, institution_id, session_id, transfer_session_id,
					decision_type, outcome, rule, reason_codes, gate_results, score_result_id, policy_version,
					policy_digest, basis, decided_by, supersedes_decision_id, state)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
				id, req.TenantID, req.InstitutionID, nilUUID(req.SessionID), nilUUID(req.TransferSessionID),
				string(dec.Type), string(dec.Outcome), string(dec.Rule), append([]string{}, dec.ReasonCodes...),
				gateJSON, dec.ScoreResultID, dec.PolicyVersion, dec.PolicyDigest, string(dec.Basis), req.Actor.ID,
				req.Supersedes, string(state))
			if err != nil {
				return fmt.Errorf("policy: insert decision: %w", err)
			}
			return nil
		},
	})
	if err != nil {
		return Recorded{}, err
	}
	return Recorded{DecisionID: res.AggregateID, Existing: res.Replayed}, nil
}

func validateRequest(req RecordRequest) error {
	dec := req.Decision
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil:
		return errors.New("policy: a decision needs a tenant and an institution")
	case (req.SessionID == uuid.Nil) == (req.TransferSessionID == uuid.Nil):
		return errors.New("policy: a decision is about a verification session or a transfer, not both and not neither")
	case strings.TrimSpace(req.CommandID) == "" || strings.TrimSpace(req.Actor.ID) == "":
		return errors.New("policy: a decision needs a command id and an actor")
	case dec.PolicyVersion == "" || dec.PolicyDigest == "" || dec.Rule == "":
		return errors.New("policy: a decision must name the policy and rule that produced it")
	case dec.Outcome.severity() == 0:
		return fmt.Errorf("policy: unknown outcome %q", dec.Outcome)
	case len(dec.GateResults) == 0:
		return errors.New("policy: a decision must carry the gate results it rests on")
	}
	switch dec.Type {
	case TypeOnboarding:
		if req.SessionID == uuid.Nil {
			return errors.New("policy: an onboarding decision is about a verification session")
		}
		if dec.Basis != BasisAutomated || req.Actor.Kind != fsm.ActorService {
			return errors.New("policy: an onboarding decision is automated and recorded by a service")
		}
	case TypePreDisclosure:
		if req.TransferSessionID == uuid.Nil {
			return errors.New("policy: a pre-disclosure decision is about a transfer")
		}
		if dec.Basis != BasisAutomated || req.Actor.Kind != fsm.ActorService {
			return errors.New("policy: a pre-disclosure decision is automated and recorded by a service")
		}
	case TypeManualReviewResolution:
		if dec.Basis != BasisManualReview || req.Actor.Kind != fsm.ActorReviewer {
			return errors.New("policy: a review resolution is recorded by its reviewer")
		}
		if req.Supersedes == nil {
			return errors.New("policy: a review resolution supersedes the decision under review")
		}
	default:
		return fmt.Errorf("policy: unknown decision type %q", dec.Type)
	}
	return nil
}

// subject is what a decision is about, and its id.
func (r RecordRequest) subject() (string, uuid.UUID) {
	if r.TransferSessionID != uuid.Nil {
		return "transfer_session", r.TransferSessionID
	}
	return "session", r.SessionID
}

// nilUUID writes a NULL rather than the zero uuid, which is a value.
func nilUUID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// supersedable refuses to supersede a decision from another session, or one
// that was not waiting for somebody when it was made.
func supersedable(prior, sessionID uuid.UUID) applier.Guard[State] {
	return func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
		var (
			owner   uuid.UUID
			outcome string
		)
		if err := tx.QueryRow(ctx, `SELECT session_id, outcome FROM decisions WHERE decision_id = $1`, prior).Scan(&owner, &outcome); err != nil {
			return fmt.Errorf("policy: read the decision being superseded: %w", err)
		}
		if owner != sessionID {
			return fsm.PreconditionFailed("DECISION_OTHER_SESSION", "decision %s belongs to another session", prior)
		}
		// A decision that may be superseded is one that parked the session to
		// wait for somebody: a reviewer, or — since P2.5 — the customer. The
		// invariant is unchanged: VERIFIED and REJECTED are answers, not
		// waiting rooms, and neither may be overwritten by a later decision.
		if o := Outcome(outcome); o != OutcomeManualReview && o != OutcomeStepUp {
			return fsm.Conflict("%s: decision %s is %s; only a decision that is waiting for somebody can be superseded",
				ReasonPriorDecisionNotInReview, prior, outcome)
		}
		return nil
	}
}

// Stored is a decision as persisted.
type Stored struct {
	DecisionID    uuid.UUID
	SessionID     uuid.UUID
	State         State
	Decision      Decision
	DecidedBy     string
	Supersedes    *uuid.UUID
	SupersededBy  *uuid.UUID
	DecidedAt     time.Time
	InstitutionID uuid.UUID
}

// Load reads one decision.
func Load(ctx context.Context, db DB, tenantID, decisionID uuid.UUID) (Stored, error) {
	return loadWhere(ctx, db, `tenant_id = $1 AND decision_id = $2`, tenantID, decisionID)
}

// Current reads a session's standing decision.
func Current(ctx context.Context, db DB, tenantID, sessionID uuid.UUID) (Stored, error) {
	return loadWhere(ctx, db, `tenant_id = $1 AND session_id = $2 AND state = 'FINAL'`, tenantID, sessionID)
}

func loadWhere(ctx context.Context, db DB, where string, args ...any) (Stored, error) {
	var (
		s                                Stored
		state, typ, outcome, rule, basis string
		gateJSON                         []byte
		policyVersion, policyDigest      string
		reasons                          []string
	)
	err := db.QueryRow(ctx, `
		SELECT decision_id, institution_id, session_id, state, decision_type, outcome, rule, reason_codes,
		       gate_results, score_result_id, policy_version, policy_digest, basis, decided_by,
		       supersedes_decision_id, superseded_by, decided_at
		  FROM decisions WHERE `+where, args...).Scan(
		&s.DecisionID, &s.InstitutionID, &s.SessionID, &state, &typ, &outcome, &rule, &reasons,
		&gateJSON, &s.Decision.ScoreResultID, &policyVersion, &policyDigest, &basis, &s.DecidedBy,
		&s.Supersedes, &s.SupersededBy, &s.DecidedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, fsm.NotFound("no decision matches")
	}
	if err != nil {
		return Stored{}, fmt.Errorf("policy: load decision: %w", err)
	}
	var results map[gates.ID]verification.Result
	if err := json.Unmarshal(gateJSON, &results); err != nil {
		return Stored{}, fmt.Errorf("policy: decode gate results: %w", err)
	}
	s.State = State(state)
	s.Decision.Type, s.Decision.Outcome, s.Decision.Rule = DecisionType(typ), Outcome(outcome), Rule(rule)
	s.Decision.Basis, s.Decision.ReasonCodes, s.Decision.GateResults = Basis(basis), reasons, results
	s.Decision.PolicyVersion, s.Decision.PolicyDigest = policyVersion, policyDigest
	return s, nil
}
