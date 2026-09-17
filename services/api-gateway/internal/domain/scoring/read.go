package scoring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Stored is a ScoreResult as persisted.
type Stored struct {
	ScoreResultID uuid.UUID
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	State         State
	Version       int
	Result        Result
	InputSchema   string
	// InputHash is the keyed digest of the input the result was computed from.
	InputHash      []byte
	HashKeyVersion int
	Supersedes     *uuid.UUID
	SupersededBy   *uuid.UUID
	GeneratedAt    time.Time
	Features       []Feature
}

const storedColumns = `score_result_id, tenant_id, institution_id, session_id, state, version, status, score,
	score_components, tier, decision_candidate, reason_codes, input_schema, model_version,
	scoring_config_version, feature_schema_version, engine_build_digest, input_hash,
	input_hash_key_version, supersedes_score_result_id, superseded_by, generated_at`

// Load reads one result and its features.
func Load(ctx context.Context, db DB, tenantID, scoreResultID uuid.UUID) (Stored, error) {
	return loadWhere(ctx, db, `tenant_id = $1 AND score_result_id = $2`, tenantID, scoreResultID)
}

// Current reads a session's current result: the one not superseded.
func Current(ctx context.Context, db DB, tenantID, sessionID uuid.UUID) (Stored, error) {
	return loadWhere(ctx, db, `tenant_id = $1 AND session_id = $2 AND state <> 'SUPERSEDED'`, tenantID, sessionID)
}

func loadWhere(ctx context.Context, db DB, where string, args ...any) (Stored, error) {
	var (
		s                                   Stored
		state, status                       string
		components                          []byte
		tier, candidate                     *string
		reasons                             []string
		modelVersion, configVersion, schema string
		buildDigest                         string
	)
	err := db.QueryRow(ctx, `SELECT `+storedColumns+` FROM score_results WHERE `+where, args...).Scan(
		&s.ScoreResultID, &s.TenantID, &s.InstitutionID, &s.SessionID, &state, &s.Version, &status, &s.Result.Score,
		&components, &tier, &candidate, &reasons, &s.InputSchema, &modelVersion,
		&configVersion, &schema, &buildDigest, &s.InputHash,
		&s.HashKeyVersion, &s.Supersedes, &s.SupersededBy, &s.GeneratedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, fsm.NotFound("no score result matches")
	}
	if err != nil {
		return Stored{}, fmt.Errorf("scoring: load result: %w", err)
	}

	s.State = State(state)
	s.Result.Status = Status(status)
	s.Result.ModelVersion = modelVersion
	s.Result.ScoringConfigVersion = configVersion
	s.Result.FeatureSchemaVersion = schema
	s.Result.EngineBuildDigest = buildDigest
	s.Result.ReasonCodes = reasons
	if tier != nil {
		s.Result.Tier = *tier
	}
	if candidate != nil {
		s.Result.DecisionCandidate = *candidate
	}
	if components != nil {
		if err := json.Unmarshal(components, &s.Result.ScoreComponents); err != nil {
			return Stored{}, fmt.Errorf("scoring: decode components: %w", err)
		}
	}

	rows, err := db.Query(ctx, `
		SELECT feature, value_ppm, confidence_ppm, source_evidence_ids, provider_class
		  FROM score_features WHERE score_result_id = $1 ORDER BY feature`, s.ScoreResultID)
	if err != nil {
		return Stored{}, fmt.Errorf("scoring: load features: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var f Feature
		if err := rows.Scan(&f.Name, &f.ValuePPM, &f.ConfidencePPM, &f.SourceEvidenceIDs, &f.ProviderClass); err != nil {
			return Stored{}, fmt.Errorf("scoring: scan feature: %w", err)
		}
		s.Features = append(s.Features, f)
	}
	if err := rows.Err(); err != nil {
		return Stored{}, fmt.Errorf("scoring: read features: %w", err)
	}
	return s, nil
}
