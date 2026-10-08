package scoring

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DB is what results are read with.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Hasher computes keyed digests; digest.Keyring satisfies it.
type Hasher interface {
	HMAC(purpose string, data []byte) ([]byte, int, error)
}

// Scorer turns a session's gate verdict into a recorded ScoreResult.
//
// Computing and recording are separate steps. The engine runs outside any
// transaction, bounded by a timeout; the result is then recorded in the same
// unit as the session transition and the decision that rest on it.
type Scorer struct {
	app      *applier.Applier
	registry *Registry
	hasher   Hasher
	actorID  string
	timeout  time.Duration
}

// NewScorer builds the service.
func NewScorer(app *applier.Applier, registry *Registry, hasher Hasher, actorID string, timeout time.Duration) (*Scorer, error) {
	if app == nil || registry == nil || hasher == nil {
		return nil, errors.New("scoring: a scorer needs an applier, a registry and a hasher")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("scoring: a scorer needs a service identity")
	}
	return &Scorer{app: app, registry: registry, hasher: hasher, actorID: actorID, timeout: timeout}, nil
}

// Computed is a result ready to record, with the input that produced it.
type Computed struct {
	Input  Input
	Result Result
	// InputHash is HMAC-SHA-256 under the scoring key of the canonical input.
	InputHash      []byte
	HashKeyVersion int
}

// Compute scores a session's evidence with the scorer's registry and key.
func (s *Scorer) Compute(ctx context.Context, gateInput gates.Input, verdict gates.Results, institutionID, sessionID uuid.UUID, modelVersion string) (Computed, error) {
	return Compute(ctx, s.registry, s.hasher, s.timeout, gateInput, verdict, institutionID, sessionID, modelVersion)
}

// Compute scores a session's evidence, or records that it will not be scored.
//
// When any gate failed the engine is not called at all: the outcome is already
// REJECTED, and nothing a score could say would change it. That is a property
// of this function, not a convention its callers are trusted to keep.
func Compute(ctx context.Context, registry *Registry, hasher Hasher, timeout time.Duration, gateInput gates.Input, verdict gates.Results, institutionID, sessionID uuid.UUID, modelVersion string) (Computed, error) {
	in := BuildInput(gateInput, verdict, institutionID, sessionID, modelVersion)
	hash, keyVersion, err := InputHash(hasher, in)
	if err != nil {
		return Computed{}, err
	}

	var res Result
	if verdict.Failed() {
		res = NotScored(in)
	} else {
		res = registry.Run(ctx, in, timeout)
	}
	return Computed{Input: in, Result: res, InputHash: hash, HashKeyVersion: keyVersion}, nil
}

// InputHash is the keyed digest of an input's canonical encoding.
func InputHash(h Hasher, in Input) ([]byte, int, error) {
	canonical, err := canonjson.Marshal(in.Normalise())
	if err != nil {
		return nil, 0, fmt.Errorf("scoring: canonicalise input: %w", err)
	}
	sum, version, err := h.HMAC(digest.PurposeScoring, canonical)
	if err != nil {
		return nil, 0, fmt.Errorf("scoring: hash input: %w", err)
	}
	return sum, version, nil
}

// RecordRequest records a computed result.
type RecordRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	Computed      Computed
	// Supersedes is the session's current result, when this is a re-score
	// during manual review.
	Supersedes    *uuid.UUID
	CommandID     string
	CorrelationID string
}

// Recorded identifies the stored result.
type Recorded struct {
	ScoreResultID uuid.UUID
	Status        Status
	// Existing reports that the result was already stored — by this command or
	// by another that scored the same input — and nothing was written.
	Existing bool
}

// Record stores a result in its own unit.
func (s *Scorer) Record(ctx context.Context, req RecordRequest) (Recorded, error) {
	var out Recorded
	run := func() error {
		return s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
			if req.Supersedes != nil {
				if err := u.Lock(ctx, LockRef(req.TenantID, *req.Supersedes)); err != nil {
					return err
				}
			}
			var err error
			out, err = s.RecordIn(ctx, u, req)
			return err
		})
	}
	err := run()
	if naturalKeyRace(err) {
		// Another command stored the same result between our lookup and our
		// insert. Running again finds it.
		err = run()
	}
	return out, err
}

// LockRef names a stored result for Unit.Lock. A unit that supersedes a result
// must lock it together with every other row it transitions.
func LockRef(tenantID, scoreResultID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: Machine.Name(), ID: scoreResultID},
		Table: "score_results", IDColumn: "score_result_id",
	}
}

// RecordIn stores a result inside a caller's unit.
func (s *Scorer) RecordIn(ctx context.Context, u *applier.Unit, req RecordRequest) (Recorded, error) {
	c := req.Computed
	if err := validateRecord(req); err != nil {
		return Recorded{}, err
	}

	if existing, ok, err := s.existing(ctx, u.Tx(), req); err != nil || ok {
		return existing, err
	}

	trigger, ok := map[Status]fsm.Trigger{
		StatusGenerated: TriggerGenerated, StatusErrored: TriggerErrored, StatusNotScored: TriggerNotScored,
	}[c.Result.Status]
	if !ok {
		return Recorded{}, fmt.Errorf("scoring: cannot record a result with status %q", c.Result.Status)
	}

	id := uuid.Must(uuid.NewV7())
	actor := applier.Actor{Kind: fsm.ActorService, ID: s.actorID}
	versions := []string{c.Result.ModelVersion, c.Result.FeatureSchemaVersion}

	if req.Supersedes != nil {
		prior := *req.Supersedes
		if _, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "score_results", IDColumn: "score_result_id",
			ID: prior, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Columns: map[string]any{"superseded_by": id},
			Guard:   sameSession(prior, req.SessionID),
			Command: applier.Command{
				Trigger: TriggerSupersede, Actor: actor,
				CommandID: req.CommandID + ":supersede", CorrelationID: req.CorrelationID,
				Payload: map[string]any{"session_id": req.SessionID.String(), "superseded_by": id.String()},
			},
		}); err != nil {
			return Recorded{}, err
		}
	}

	payload := map[string]any{
		"session_id":             req.SessionID.String(),
		"status":                 string(c.Result.Status),
		"model_version":          c.Result.ModelVersion,
		"feature_schema_version": c.Result.FeatureSchemaVersion,
		"scoring_config_version": c.Result.ScoringConfigVersion,
		"input_hash":             base64.RawURLEncoding.EncodeToString(c.InputHash),
		"input_hash_key_version": c.HashKeyVersion,
	}
	if req.Supersedes != nil {
		payload["supersedes"] = req.Supersedes.String()
	}

	res, err := applier.CreateIn(ctx, u, applier.Creation[State]{
		Machine: Machine, Table: "score_results", IDColumn: "score_result_id",
		ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
		Command: applier.Command{
			Trigger: trigger, Actor: actor, CommandID: req.CommandID, CorrelationID: req.CorrelationID,
			Payload: payload, ReasonCodes: c.Result.ReasonCodes, ModelVersions: versions,
		},
		Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
			return insertResult(ctx, tx, id, state, req)
		},
	})
	if err != nil {
		return Recorded{}, err
	}
	return Recorded{ScoreResultID: res.AggregateID, Status: c.Result.Status, Existing: res.Replayed}, nil
}

func validateRecord(req RecordRequest) error {
	c := req.Computed
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.SessionID == uuid.Nil:
		return errors.New("scoring: a result needs a tenant, institution and session")
	case strings.TrimSpace(req.CommandID) == "":
		return errors.New("scoring: a result needs a command id")
	case c.Input.SessionID != req.SessionID || c.Input.InstitutionID != req.InstitutionID:
		// A result computed for one session recorded against another would be
		// an explanation of the wrong decision.
		return errors.New("scoring: the computed input belongs to a different session or institution")
	case len(c.InputHash) != digest.Size || c.HashKeyVersion <= 0:
		return errors.New("scoring: a result needs a keyed input hash")
	case c.Result.ModelVersion == "" || c.Result.FeatureSchemaVersion == "":
		return errors.New("scoring: a result needs its model and feature schema versions")
	}
	return nil
}

// existing finds a result already stored for this request's natural key.
//
// A match created by this same command is a replay. A match created by another
// command is the same result reached twice, which is fine while it is current;
// once superseded it cannot be the answer to a new request, because the
// session has moved past it.
//
// Without a match, a request that is not a re-score must find the session with
// no current result: a second, different score for the same session is a
// conflict to report, not a row to add.
func (s *Scorer) existing(ctx context.Context, tx pgx.Tx, req RecordRequest) (Recorded, bool, error) {
	c := req.Computed
	query := `
		SELECT r.score_result_id, r.state, r.status,
		       EXISTS (SELECT 1 FROM domain_events e
		                WHERE e.aggregate_id = r.score_result_id AND e.causation_id = $3
		                  AND e.aggregate_version = 1)
		  FROM score_results r
		 WHERE r.tenant_id = $1 AND r.session_id = $2 AND `
	args := []any{req.TenantID, req.SessionID, req.CommandID}
	if c.Result.Status == StatusNotScored {
		query += `r.status = 'NOT_SCORED'`
	} else {
		// An engine fault is not an answer about this input, so it does not
		// satisfy a *later* attempt at the same one — but it still satisfies a
		// replay of the command that produced it, or a redelivered message
		// would write a second identical failure.
		query += `r.status <> 'NOT_SCORED' AND r.input_hash = $4 AND r.model_version = $5
		          AND (NOT (r.status = 'ERRORED' AND r.reason_codes && $6)
		               OR EXISTS (SELECT 1 FROM domain_events e
		                           WHERE e.aggregate_id = r.score_result_id AND e.causation_id = $3
		                             AND e.aggregate_version = 1))`
		args = append(args, c.InputHash, c.Result.ModelVersion, EngineFaultReasons())
	}

	var (
		id            uuid.UUID
		state, status string
		ownCommand    bool
	)
	switch err := tx.QueryRow(ctx, query, args...).Scan(&id, &state, &status, &ownCommand); {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return Recorded{}, false, fmt.Errorf("scoring: look up existing result: %w", err)
	default:
		if State(state) == StateSuperseded && !ownCommand {
			return Recorded{}, false, fsm.Conflict("this input was already scored for session %s, and that result has been superseded", req.SessionID)
		}
		return Recorded{ScoreResultID: id, Status: Status(status), Existing: true}, true, nil
	}

	if req.Supersedes == nil {
		var current uuid.UUID
		switch err := tx.QueryRow(ctx, `
			SELECT score_result_id FROM score_results
			 WHERE tenant_id = $1 AND session_id = $2 AND state <> 'SUPERSEDED'`,
			req.TenantID, req.SessionID).Scan(&current); {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return Recorded{}, false, fmt.Errorf("scoring: look up current result: %w", err)
		default:
			return Recorded{}, false, fsm.Conflict("session %s already has score result %s; a different score must supersede it", req.SessionID, current)
		}
	}
	return Recorded{}, false, nil
}

// sameSession refuses to supersede another session's result.
func sameSession(prior, sessionID uuid.UUID) applier.Guard[State] {
	return func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
		var owner uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT session_id FROM score_results WHERE score_result_id = $1`, prior).Scan(&owner); err != nil {
			return fmt.Errorf("scoring: read the result being superseded: %w", err)
		}
		if owner != sessionID {
			return fsm.PreconditionFailed(ReasonOtherSession, "score result %s belongs to another session", prior)
		}
		return nil
	}
}

func insertResult(ctx context.Context, tx pgx.Tx, id uuid.UUID, state State, req RecordRequest) error {
	c := req.Computed
	r := c.Result

	var components []byte
	if r.ScoreComponents != nil {
		var err error
		if components, err = json.Marshal(r.ScoreComponents); err != nil {
			return fmt.Errorf("scoring: encode components: %w", err)
		}
	}
	reasons := append([]string{}, r.ReasonCodes...)

	if _, err := tx.Exec(ctx, `
		INSERT INTO score_results (score_result_id, tenant_id, institution_id, session_id, status, score,
			score_components, tier, decision_candidate, reason_codes, input_schema, model_version,
			scoring_config_version, feature_schema_version, engine_build_digest, input_hash,
			input_hash_key_version, supersedes_score_result_id, state)
		VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
		id, req.TenantID, req.InstitutionID, req.SessionID, string(r.Status), r.Score,
		components, r.Tier, r.DecisionCandidate, reasons, c.Input.Schema, r.ModelVersion,
		r.ScoringConfigVersion, r.FeatureSchemaVersion, r.EngineBuildDigest, c.InputHash,
		c.HashKeyVersion, req.Supersedes, string(state)); err != nil {
		return fmt.Errorf("scoring: insert result: %w", err)
	}

	for _, f := range c.Input.Features {
		ids := append([]uuid.UUID{}, f.SourceEvidenceIDs...)
		if _, err := tx.Exec(ctx, `
			INSERT INTO score_features (score_result_id, tenant_id, session_id, feature, value_ppm,
				confidence_ppm, source_evidence_ids, provider_class, feature_schema_version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			id, req.TenantID, req.SessionID, f.Name, f.ValuePPM, f.ConfidencePPM, ids,
			f.ProviderClass, c.Input.FeatureSchemaVersion); err != nil {
			return fmt.Errorf("scoring: insert feature %s: %w", f.Name, err)
		}
	}
	return nil
}

// naturalKeyRace reports a lost race on one of the result's natural keys.
func naturalKeyRace(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		return false
	}
	switch pgErr.ConstraintName {
	case "score_results_input_unique", "score_results_not_scored_unique", "score_results_one_current":
		return true
	}
	return false
}
