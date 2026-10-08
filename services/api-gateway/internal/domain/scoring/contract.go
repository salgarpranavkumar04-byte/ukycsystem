// Package scoring defines the boundary between the KYC domain and any risk
// scoring engine.
//
// Phase 1 deliberately ships no risk model. What it ships is the contract a
// model will have to satisfy, and a stub that exercises every part of it —
// validation, determinism, bounds, versioning, persistence and audit — without
// pretending to measure anything
// (docs/phase-1/09-scoring-and-policy-boundaries.md §27).
//
// Three rules shape everything here:
//
//   - Scoring runs only after the hard gates, and only if none failed. A gate
//     failure produces a NOT_SCORED result and the engine is never called.
//   - There is never a default score. A missing feature is an ERRORED result
//     naming the feature, not a zero that quietly lowers the total.
//   - A score is advisory. Policy decides, and Phase 1's policy does not look
//     at the score at all.
package scoring

import (
	"context"
	"fmt"
	"sort"

	"github.com/google/uuid"
)

// Schema identifiers.
const (
	InputSchemaV1 = "ukyc.scoring-input.v1"
)

// Status is a ScoreResult's outcome, and its state.
type Status string

const (
	// StatusGenerated means the engine produced a score.
	StatusGenerated Status = "GENERATED"
	// StatusNotScored means a hard gate failed and the engine was not called.
	StatusNotScored Status = "NOT_SCORED"
	// StatusErrored means the input violated the contract or the engine failed.
	StatusErrored Status = "ERRORED"
)

// ERRORED reason codes (§27.3, §27.5). Each invalid-input class has its own,
// so an operator can tell a caller bug from an engine fault from a missing
// check without reading logs.
const (
	ReasonInputSchemaInvalid      = "INPUT_SCHEMA_INVALID"
	ReasonUnknownFeature          = "UNKNOWN_FEATURE"
	ReasonInputOutOfRange         = "INPUT_OUT_OF_RANGE"
	ReasonMissingFeature          = "MISSING_FEATURE"
	ReasonGatesNotPassed          = "GATES_NOT_PASSED"
	ReasonModelVersionUnavailable = "MODEL_VERSION_UNAVAILABLE"
	ReasonEngineFailed            = "ENGINE_FAILED"
	ReasonEngineTimeout           = "TIMEOUT"
	ReasonHardGateFailed          = "HARD_GATE_FAILED"
)

// ReasonOtherSession refuses a re-score naming another session's result.
const ReasonOtherSession = "SCORE_RESULT_OTHER_SESSION"

// EngineFaultReasons are the ERRORED reasons that say the *engine* failed, as
// opposed to the input being wrong.
//
// The difference decides whether a result may be recorded twice for one input.
// Scoring is deterministic, so an input scored again under the same model gives
// the same answer and a second row would be noise — which is why results are
// deduplicated on the input hash. An engine fault breaks that reasoning: it is
// not a property of the input at all, and the same input scored again by a
// working engine legitimately gives a real score. Deduplicating those would
// make a broken engine's verdict permanent for that input, which is F6's stated
// recovery ("fix engine; rescore") made impossible.
//
// Every other ERRORED reason — a missing feature, an out-of-range value, an
// invalid schema — is the input's own fault and will fail again identically, so
// those stay deduplicated.
func EngineFaultReasons() []string {
	return []string{ReasonEngineFailed, ReasonEngineTimeout, ReasonModelVersionUnavailable}
}

// MaxPPM is the ceiling of every feature value and confidence.
const MaxPPM = 1_000_000

// Feature is one scoring input. Values are integers in parts per million,
// never floats: they are hashed and persisted, and a float has more than one
// encoding.
type Feature struct {
	Name              string      `json:"name"`
	ValuePPM          int         `json:"value_ppm"`
	ConfidencePPM     int         `json:"confidence_ppm"`
	SourceEvidenceIDs []uuid.UUID `json:"source_evidence_ids"`
	ProviderClass     string      `json:"provider_class"`
}

// Input is ScoringInput v1 (§27.3).
type Input struct {
	Schema                string            `json:"schema"`
	SessionID             uuid.UUID         `json:"session_id"`
	InstitutionID         uuid.UUID         `json:"institution_id"`
	SessionType           string            `json:"session_type"`
	FeatureSchemaVersion  string            `json:"feature_schema_version"`
	RequestedModelVersion string            `json:"requested_model_version"`
	Features              []Feature         `json:"features"`
	EvidenceResults       map[string]string `json:"evidence_results"`
	HardGatesAllPassed    bool              `json:"hard_gates_all_passed"`
}

// Normalise sorts everything order-insensitive, so the same facts assembled in
// a different order produce the same input — and the same input hash.
//
// It also replaces absent collections with empty ones. The canonical encoding
// has no null, and "no features" must hash the same however it was built.
func (in Input) Normalise() Input {
	out := in
	out.Features = append([]Feature{}, in.Features...)
	for i := range out.Features {
		ids := append([]uuid.UUID{}, out.Features[i].SourceEvidenceIDs...)
		sort.Slice(ids, func(a, b int) bool { return ids[a].String() < ids[b].String() })
		out.Features[i].SourceEvidenceIDs = ids
	}
	sort.Slice(out.Features, func(a, b int) bool { return out.Features[a].Name < out.Features[b].Name })
	out.EvidenceResults = make(map[string]string, len(in.EvidenceResults))
	for k, v := range in.EvidenceResults {
		out.EvidenceResults[k] = v
	}
	return out
}

// Result is ScoreResult v1 (§27.4), as the engine returns it.
//
// Ids, timestamps and the input hash are the caller's to add; an engine that
// set them would be reading a clock or a key.
type Result struct {
	Status               Status         `json:"status"`
	Score                *int           `json:"score,omitempty"`
	ScoreComponents      map[string]int `json:"score_components,omitempty"`
	Tier                 string         `json:"tier,omitempty"`
	DecisionCandidate    string         `json:"decision_candidate,omitempty"`
	ModelVersion         string         `json:"model_version"`
	ScoringConfigVersion string         `json:"scoring_config_version"`
	FeatureSchemaVersion string         `json:"feature_schema_version"`
	ReasonCodes          []string       `json:"reason_codes"`
	EngineBuildDigest    string         `json:"engine_build_digest"`
}

// Engine is the scoring boundary (§27.6).
//
// Score must be a pure, deterministic function of its input: no clock, no
// randomness, no I/O. That is what makes a stored score explainable years
// later, and what lets a new engine be registered beside an old one without the
// old one's results changing.
type Engine interface {
	ModelVersion() string
	FeatureSchemaVersion() string
	Score(ctx context.Context, in Input) (Result, error)
}

// FeatureSchema declares the features an engine version understands.
type FeatureSchema struct {
	Version  string
	Required []string
	// RequiredFor names what a particular session type requires instead of
	// Required. A reuse onboarding has no document, capture or match of its
	// own, and requiring them would make every reuse ERRORED — which reads as
	// a scoring fault rather than as the different question it is.
	RequiredFor map[string][]string
	Optional    []string
}

// Names is every feature the schema declares, required or optional, sorted.
// A policy validating weights needs it: a weight on a feature the schema does
// not have weighs nothing.
func (s FeatureSchema) Names() []string {
	out := append([]string{}, s.names()...)
	sort.Strings(out)
	return out
}

// SchemaFor is the feature schema a model version understands. It is how a
// policy validates weights without importing an engine.
func SchemaFor(modelVersion string) (FeatureSchema, error) {
	switch modelVersion {
	case StubModelVersion:
		return FeaturesV0, nil
	}
	return FeatureSchema{}, fmt.Errorf("scoring: no feature schema is registered for model %q", modelVersion)
}

func (s FeatureSchema) declares(name string) bool {
	for _, n := range s.names() {
		if n == name {
			return true
		}
	}
	return false
}

// names is every feature the schema knows, required anywhere or optional.
func (s FeatureSchema) names() []string {
	out := append(append([]string{}, s.Required...), s.Optional...)
	for _, names := range s.RequiredFor {
		out = append(out, names...)
	}
	return out
}

// requiredFor is what a session of this type cannot be scored without.
func (s FeatureSchema) requiredFor(sessionType string) []string {
	if names, ok := s.RequiredFor[sessionType]; ok {
		return names
	}
	return s.Required
}

// Validate checks an input against the contract and a schema, returning the
// specific ERRORED reason for the first violation, or "" when valid.
func Validate(in Input, schema FeatureSchema) (reason string, detail string) {
	if in.Schema != InputSchemaV1 {
		return ReasonInputSchemaInvalid, fmt.Sprintf("schema %q is not %s", in.Schema, InputSchemaV1)
	}
	if in.FeatureSchemaVersion != schema.Version {
		return ReasonInputSchemaInvalid, fmt.Sprintf("feature schema %q is not %s", in.FeatureSchemaVersion, schema.Version)
	}
	if in.SessionID == uuid.Nil || in.InstitutionID == uuid.Nil || in.SessionType == "" {
		return ReasonInputSchemaInvalid, "session, institution and session type are required"
	}
	if !in.HardGatesAllPassed {
		// A caller bug: scoring is never reached with a failed gate.
		return ReasonGatesNotPassed, "the engine was called although a hard gate did not pass"
	}

	seen := map[string]bool{}
	for _, f := range in.Features {
		if !schema.declares(f.Name) {
			return ReasonUnknownFeature, fmt.Sprintf("feature %q is not declared in %s", f.Name, schema.Version)
		}
		if seen[f.Name] {
			return ReasonInputSchemaInvalid, fmt.Sprintf("feature %q appears twice", f.Name)
		}
		seen[f.Name] = true
		if f.ValuePPM < 0 || f.ValuePPM > MaxPPM || f.ConfidencePPM < 0 || f.ConfidencePPM > MaxPPM {
			return ReasonInputOutOfRange, fmt.Sprintf("feature %q is outside 0-%d", f.Name, MaxPPM)
		}
	}
	for _, name := range schema.requiredFor(in.SessionType) {
		if !seen[name] {
			// Never defaulted to zero.
			return ReasonMissingFeature, fmt.Sprintf("required feature %q is missing", name)
		}
	}
	return "", ""
}
