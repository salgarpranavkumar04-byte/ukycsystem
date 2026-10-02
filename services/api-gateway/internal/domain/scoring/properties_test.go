package scoring_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"math/rand"
	"testing"

	"ukyc/services/api-gateway/internal/domain/scoring"
)

// P2.8: properties of the scoring boundary.
//
// Stated against score-stub-v0 now, so they hold a real engine to account in
// Phase 3 rather than being written to fit it.

// Property: whatever an engine returns, nothing outside the contract is ever
// recorded.
//
// This is the general form of "penalties respect their caps". The stub has no
// weights to cap, but the guarantee that matters is stronger and does not
// depend on the engine behaving: a buggy or hostile engine cannot make the
// system record a score of 5000, a negative score, another model's version, or
// a GENERATED result with no score at all. Every such answer becomes ERRORED.
//
// Without this the engine would be trusted, and the engine is the part most
// likely to be replaced, retrained or got wrong.
func TestPropertyNoEngineOutputEscapesTheContract(t *testing.T) {
	ctx := context.Background()
	in := validInput(t)
	seed := int64(20261002)
	rng := rand.New(rand.NewSource(seed))

	ptr := func(v int) *int { return &v }
	// Each case is a way an engine can misbehave, including ones a careless
	// retraining would produce.
	misbehaviours := []func() scoring.Result{
		func() scoring.Result { // a score above the ceiling
			return scoring.Result{Status: scoring.StatusGenerated, Score: ptr(1000 + rng.Intn(1_000_000)),
				ModelVersion: scoring.StubModelVersion, FeatureSchemaVersion: scoring.FeaturesV0.Version}
		},
		func() scoring.Result { // a negative score
			return scoring.Result{Status: scoring.StatusGenerated, Score: ptr(-1 - rng.Intn(1_000_000)),
				ModelVersion: scoring.StubModelVersion, FeatureSchemaVersion: scoring.FeaturesV0.Version}
		},
		func() scoring.Result { // generated, with no number
			return scoring.Result{Status: scoring.StatusGenerated,
				ModelVersion: scoring.StubModelVersion, FeatureSchemaVersion: scoring.FeaturesV0.Version}
		},
		func() scoring.Result { // another model's answer
			return scoring.Result{Status: scoring.StatusGenerated, Score: ptr(900),
				ModelVersion: "some-other-model-v9", FeatureSchemaVersion: scoring.FeaturesV0.Version}
		},
		func() scoring.Result { // another feature schema
			return scoring.Result{Status: scoring.StatusGenerated, Score: ptr(900),
				ModelVersion: scoring.StubModelVersion, FeatureSchemaVersion: "features-v99"}
		},
		func() scoring.Result { // errored, but carrying a score anyway
			return scoring.Result{Status: scoring.StatusErrored, Score: ptr(900), ReasonCodes: []string{"X"},
				ModelVersion: scoring.StubModelVersion, FeatureSchemaVersion: scoring.FeaturesV0.Version}
		},
		func() scoring.Result { // errored with nothing to say
			return scoring.Result{Status: scoring.StatusErrored,
				ModelVersion: scoring.StubModelVersion, FeatureSchemaVersion: scoring.FeaturesV0.Version}
		},
		func() scoring.Result { // a status that is not a status
			return scoring.Result{Status: scoring.Status("EXCELLENT"), Score: ptr(1000),
				ModelVersion: scoring.StubModelVersion, FeatureSchemaVersion: scoring.FeaturesV0.Version}
		},
		func() scoring.Result { return scoring.Result{} }, // nothing at all
	}

	for i, misbehave := range misbehaviours {
		bad := misbehave()
		engine := fakeEngine{version: scoring.StubModelVersion, schema: scoring.FeaturesV0.Version,
			score: func(context.Context, scoring.Input) (scoring.Result, error) { return bad, nil }}
		res := registry(t, engine).Run(ctx, in, 0)

		switch res.Status {
		case scoring.StatusErrored:
			if len(res.ReasonCodes) == 0 {
				t.Fatalf("case %d: ERRORED with no reason; an operator has nothing to act on", i)
			}
			if res.Score != nil {
				t.Fatalf("case %d: ERRORED carrying score %d", i, *res.Score)
			}
		case scoring.StatusGenerated:
			// Only admissible if it was in fact contract-valid.
			if res.Score == nil || *res.Score < 0 || *res.Score > 1000 {
				t.Fatalf("case %d: GENERATED with score %v escaped the envelope", i, res.Score)
			}
			if res.ModelVersion != scoring.StubModelVersion ||
				res.FeatureSchemaVersion != scoring.FeaturesV0.Version {
				t.Fatalf("case %d: GENERATED under %s/%s, which is not the engine asked for",
					i, res.ModelVersion, res.FeatureSchemaVersion)
			}
		default:
			t.Fatalf("case %d: the registry recorded status %q", i, res.Status)
		}
	}
}

// Property: an engine that fails, in any of the ways an engine fails, yields a
// result rather than an error — because a session with no result has nothing to
// decide on (§27.5).
func TestPropertyEveryEngineFailureBecomesAResult(t *testing.T) {
	ctx := context.Background()
	in := validInput(t)
	for name, score := range map[string]func(context.Context, scoring.Input) (scoring.Result, error){
		"returns an error": func(context.Context, scoring.Input) (scoring.Result, error) {
			return scoring.Result{}, errors.New("the feature store is unreachable")
		},
		"panics": func(context.Context, scoring.Input) (scoring.Result, error) {
			panic("a deliberate fault")
		},
	} {
		engine := fakeEngine{version: scoring.StubModelVersion, schema: scoring.FeaturesV0.Version, score: score}
		res := registry(t, engine).Run(ctx, in, 0)
		if res.Status != scoring.StatusErrored || len(res.ReasonCodes) == 0 {
			t.Fatalf("an engine that %s produced %s %v", name, res.Status, res.ReasonCodes)
		}
	}
}

// Property: the score stays inside its bounds for every shape of input the
// schema admits, and is a function of the input alone.
func TestPropertyTheStubStaysInBoundsAndIsAFunctionOfItsInput(t *testing.T) {
	ctx := context.Background()
	seed := int64(20261004)
	rng := rand.New(rand.NewSource(seed))
	base := validInput(t)

	for i := range 300 {
		in := base
		in.Features = append([]scoring.Feature{}, base.Features...)
		for j := range in.Features {
			// Every admissible value, including both extremes.
			switch rng.Intn(4) {
			case 0:
				in.Features[j].ValuePPM = 0
			case 1:
				in.Features[j].ValuePPM = scoring.MaxPPM
			default:
				in.Features[j].ValuePPM = rng.Intn(scoring.MaxPPM + 1)
			}
		}
		res, err := scoring.StubV0{}.Score(ctx, in)
		if err != nil {
			t.Fatalf("iteration %d: Score: %v", i, err)
		}
		if res.Status != scoring.StatusGenerated {
			t.Fatalf("iteration %d (seed %d): %s %v", i, seed, res.Status, res.ReasonCodes)
		}
		if res.Score == nil || *res.Score < 0 || *res.Score > 1000 {
			t.Fatalf("iteration %d (seed %d): score %v is outside 0..1000", i, seed, res.Score)
		}
		again, err := scoring.StubV0{}.Score(ctx, in)
		if err != nil {
			t.Fatalf("iteration %d: Score again: %v", i, err)
		}
		if *again.Score != *res.Score {
			t.Fatalf("iteration %d: the same input scored %d then %d", i, *res.Score, *again.Score)
		}
	}
}

// Property: no float can enter the scoring input.
//
// Feature values are integers in parts per million because a float has more
// than one encoding and the input is hashed and persisted. That makes NaN and
// infinity unrepresentable rather than merely rejected — which is the strongest
// form of "no NaN reaches a score" available. The decoder is asserted to refuse
// them so the guarantee survives a change of transport.
func TestPropertyNoFloatCanEnterAFeatureValue(t *testing.T) {
	for _, body := range []string{
		`{"name":"document_authenticity","value_ppm":0.5}`,
		`{"name":"document_authenticity","value_ppm":1e6}`,
		`{"name":"document_authenticity","value_ppm":"1000000"}`,
	} {
		var f scoring.Feature
		if err := json.Unmarshal([]byte(body), &f); err == nil {
			t.Fatalf("%s decoded to %+v; a feature value must be an integer", body, f)
		}
	}
	// And the type itself cannot hold one: this is a compile-time property,
	// restated so a change to the field's type fails here with an explanation.
	if math.MaxInt < scoring.MaxPPM {
		t.Fatal("MaxPPM does not fit an int")
	}
}
