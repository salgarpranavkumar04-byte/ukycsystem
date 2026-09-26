package scoring

import (
	"context"
	"crypto/sha256"
	"fmt"
)

// PHASE1 STAND-IN — replaced when the scoring engine is designed. Do not add
// weights, calibration or scenario logic here (§27.7).
//
// score-stub-v0 exists to exercise the contract end to end: validation,
// determinism, bounds, versioning, persistence and audit. Its number is the
// share of features that fully passed. It is **not a risk measure**, and Phase
// 1's policy does not read it.

// StubModelVersion identifies the stub.
const StubModelVersion = "score-stub-v0"

// FeaturesV0 is the feature schema the stub understands.
var FeaturesV0 = FeatureSchema{
	Version:  "features-v0",
	Required: []string{FeatureDocumentAuthenticity, FeatureLivenessAssurance, FeatureIdentityAssurance},
	// A reuse onboarding verified no document and saw no capture of its own:
	// what it has is the intake of another institution's verification.
	RequiredFor: map[string][]string{"ONBOARDING_REUSE": {FeatureReuseIntake}},
}

// Feature names in features-v0.
const (
	FeatureDocumentAuthenticity = "document_authenticity"
	FeatureLivenessAssurance    = "liveness_assurance"
	FeatureIdentityAssurance    = "identity_assurance"
	// FeatureReuseIntake is the reuse intake's own result: whether the
	// delivery verified as this institution's own.
	FeatureReuseIntake = "reuse_intake"
)

// StubV0 is the Phase 1 stand-in engine.
type StubV0 struct{}

// ModelVersion implements Engine.
func (StubV0) ModelVersion() string { return StubModelVersion }

// FeatureSchemaVersion implements Engine.
func (StubV0) FeatureSchemaVersion() string { return FeaturesV0.Version }

// stubBuildDigest identifies the stub's scoring logic. It is a digest of the
// rule's own description rather than of the binary, so it changes only when the
// rule does, and two builds of the same rule agree.
var stubBuildDigest = func() string {
	sum := sha256.Sum256([]byte("score-stub-v0|floor(1000*passed/total)|passed=value_ppm==1000000|tier=STUB"))
	return fmt.Sprintf("sha256:%x", sum)
}()

// Score implements Engine.
func (StubV0) Score(_ context.Context, in Input) (Result, error) {
	base := Result{
		ModelVersion:         StubModelVersion,
		ScoringConfigVersion: "none",
		FeatureSchemaVersion: FeaturesV0.Version,
		EngineBuildDigest:    stubBuildDigest,
	}

	if reason, _ := Validate(in, FeaturesV0); reason != "" {
		base.Status = StatusErrored
		base.ReasonCodes = []string{reason}
		return base, nil
	}

	passed := 0
	for _, f := range in.Features {
		if f.ValuePPM == MaxPPM {
			passed++
		}
	}
	total := len(in.Features)
	// Validate guarantees the required features are present, so total > 0.
	score := 1000 * passed / total

	base.Status = StatusGenerated
	base.Score = &score
	base.ScoreComponents = map[string]int{"passed_features": passed, "total_features": total}
	base.Tier = "STUB"
	base.ReasonCodes = []string{"STUB_ENGINE"}
	return base, nil
}
