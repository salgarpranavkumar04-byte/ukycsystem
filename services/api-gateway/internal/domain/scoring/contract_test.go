package scoring_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
)

var update = flag.Bool("update", false, "rewrite golden files")

// §27.8 Determinism: identical input, byte-identical result, 1000 times.
func TestStubIsDeterministicAcrossAThousandRuns(t *testing.T) {
	in := validInput(t)
	engine := scoring.StubV0{}
	reg := registry(t, engine)

	first, err := engine.Score(context.Background(), in)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	if first.Status != scoring.StatusGenerated {
		t.Fatalf("the reference input was not scored: %+v", first)
	}
	want := canonical(t, first)

	for i := 0; i < 1000; i++ {
		direct, err := engine.Score(context.Background(), in)
		if err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		if got := canonical(t, direct); !bytes.Equal(got, want) {
			t.Fatalf("run %d differs:\n got %s\nwant %s", i, got, want)
		}
		if got := canonical(t, reg.Run(context.Background(), in, time.Second)); !bytes.Equal(got, want) {
			t.Fatalf("run %d through the registry differs:\n got %s\nwant %s", i, got, want)
		}
	}
}

// goldenCases are the inputs whose results are pinned: a realistic all-passing
// session, and a hand-built one with partial values so the pinned score is not
// the ceiling any rule would produce.
func goldenCases(t testing.TB) []scoring.Input {
	t.Helper()
	partial := validInput(t)
	partial.Features[0].ValuePPM = scoring.MaxPPM - 1
	partial.Features[2].ConfidencePPM = 250_000
	return []scoring.Input{validInput(t), partial}
}

// goldenBytes renders every golden case, input and result, one line each.
func goldenBytes(t testing.TB) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, in := range goldenCases(t) {
		res, err := scoring.StubV0{}.Score(context.Background(), in)
		if err != nil {
			t.Fatalf("Score: %v", err)
		}
		buf.Write(canonical(t, in))
		buf.WriteByte('\n')
		buf.Write(canonical(t, res))
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// §27.8 Determinism across process restarts: a fresh process computes the same
// bytes, and so does every future build, against the committed golden file.
func TestStubMatchesAFreshProcessAndTheGoldenFile(t *testing.T) {
	got := goldenBytes(t)

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcessPrintsTheStubResult$", "-test.count=1")
	cmd.Env = append(os.Environ(), "UKYC_SCORING_HELPER=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper process: %v", err)
	}
	child, _, ok := bytes.Cut(out, []byte("--end--"))
	if !ok {
		t.Fatalf("helper process printed no result:\n%s", out)
	}
	if !bytes.Equal(child, got) {
		t.Fatalf("a fresh process computed different bytes:\nchild %s\n this %s", child, got)
	}

	golden := filepath.Join("testdata", "score-stub-v0.golden")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run with -update to create it): %v", err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("score-stub-v0 no longer reproduces its stored results; a changed rule is a new model version:\n got %s\nwant %s", got, want)
	}
}

func TestHelperProcessPrintsTheStubResult(t *testing.T) {
	if os.Getenv("UKYC_SCORING_HELPER") != "1" {
		t.Skip("helper for TestStubMatchesAFreshProcessAndTheGoldenFile")
	}
	fmt.Printf("%s--end--\n", goldenBytes(t))
}

// §27.8 Bounds: 0 ≤ score ≤ 1000 for generated inputs, and nothing but a
// score or a specific error ever comes back.
//
// A seeded generator rather than a property-testing library: the inputs are
// small and flat, and a fixed seed makes any failure reproducible by number.
func TestScoresStayInBoundsForGeneratedInputs(t *testing.T) {
	names := []string{
		scoring.FeatureDocumentAuthenticity, scoring.FeatureLivenessAssurance,
		scoring.FeatureIdentityAssurance, "undeclared_feature",
	}
	edges := []int{-1, 0, 1, scoring.MaxPPM - 1, scoring.MaxPPM, scoring.MaxPPM + 1}
	value := func(r *rand.Rand) int {
		if r.IntN(3) == 0 {
			return edges[r.IntN(len(edges))]
		}
		return r.IntN(scoring.MaxPPM + 1)
	}

	reg := registry(t, scoring.StubV0{})
	generated := 0
	for seed := uint64(0); seed < 5000; seed++ {
		r := rand.New(rand.NewPCG(seed, 0x75_6b_79_63))
		in := validInput(t)
		in.Features = nil
		for _, n := range names {
			include := r.IntN(10) != 0 // a required feature goes missing one time in ten
			if n == "undeclared_feature" {
				include = r.IntN(6) == 0
			}
			if !include {
				continue
			}
			in.Features = append(in.Features, scoring.Feature{
				Name: n, ValuePPM: value(r), ConfidencePPM: value(r),
				SourceEvidenceIDs: []uuid.UUID{evidenceID(r.IntN(50))}, ProviderClass: "STAND_IN",
			})
		}
		if r.IntN(12) == 0 && len(in.Features) > 0 {
			in.Features = append(in.Features, in.Features[0])
		}
		in.HardGatesAllPassed = r.IntN(12) != 0

		res := reg.Run(context.Background(), in, time.Second)
		switch res.Status {
		case scoring.StatusGenerated:
			generated++
			if res.Score == nil || *res.Score < 0 || *res.Score > 1000 {
				t.Fatalf("seed %d: generated score %v is out of bounds", seed, res.Score)
			}
		case scoring.StatusErrored:
			if res.Score != nil {
				t.Fatalf("seed %d: an ERRORED result carries score %d; there is no default score", seed, *res.Score)
			}
			if len(res.ReasonCodes) != 1 {
				t.Fatalf("seed %d: ERRORED with reasons %v, want exactly one", seed, res.ReasonCodes)
			}
		default:
			t.Fatalf("seed %d: the engine path returned %s", seed, res.Status)
		}
	}
	if generated < 500 {
		t.Fatalf("only %d of 5000 generated inputs were valid; the generator is not exercising the score", generated)
	}
}

// §27.8 Schema validation: each invalid class has its own reason.
func TestEachInvalidInputClassYieldsItsOwnReason(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*scoring.Input)
		reason string
	}{
		{"unknown input schema", func(in *scoring.Input) { in.Schema = "ukyc.scoring-input.v0" }, scoring.ReasonInputSchemaInvalid},
		{"feature schema the engine does not know", func(in *scoring.Input) { in.FeatureSchemaVersion = "features-v9" }, scoring.ReasonInputSchemaInvalid},
		{"no session", func(in *scoring.Input) { in.SessionID = uuid.Nil }, scoring.ReasonInputSchemaInvalid},
		{"no session type", func(in *scoring.Input) { in.SessionType = "" }, scoring.ReasonInputSchemaInvalid},
		{"duplicate feature", func(in *scoring.Input) { in.Features = append(in.Features, in.Features[0]) }, scoring.ReasonInputSchemaInvalid},
		{"undeclared feature", func(in *scoring.Input) { in.Features[0].Name = "credit_bureau_hit" }, scoring.ReasonUnknownFeature},
		{"value above range", func(in *scoring.Input) { in.Features[0].ValuePPM = scoring.MaxPPM + 1 }, scoring.ReasonInputOutOfRange},
		{"negative value", func(in *scoring.Input) { in.Features[1].ValuePPM = -1 }, scoring.ReasonInputOutOfRange},
		{"confidence above range", func(in *scoring.Input) { in.Features[2].ConfidencePPM = scoring.MaxPPM + 1 }, scoring.ReasonInputOutOfRange},
		{"missing required feature", func(in *scoring.Input) { in.Features = in.Features[1:] }, scoring.ReasonMissingFeature},
		{"no features at all", func(in *scoring.Input) { in.Features = nil }, scoring.ReasonMissingFeature},
		{"called after a gate failed", func(in *scoring.Input) { in.HardGatesAllPassed = false }, scoring.ReasonGatesNotPassed},
	}
	reg := registry(t, scoring.StubV0{})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validInput(t)
			tc.mutate(&in)

			if reason, _ := scoring.Validate(in, scoring.FeaturesV0); reason != tc.reason {
				t.Fatalf("Validate: %q, want %q", reason, tc.reason)
			}
			res := reg.Run(context.Background(), in, time.Second)
			if res.Status != scoring.StatusErrored || len(res.ReasonCodes) != 1 || res.ReasonCodes[0] != tc.reason {
				t.Fatalf("result %s %v, want ERRORED(%s)", res.Status, res.ReasonCodes, tc.reason)
			}
			if res.Score != nil {
				t.Fatalf("an invalid input was given score %d", *res.Score)
			}
		})
	}
}

// §27.5: every way an engine can fail becomes an ERRORED result, never a
// crash, a hang or a score.
func TestEngineFailuresBecomeErroredResults(t *testing.T) {
	const v1 = "score-test-v1"
	ok := func(_ context.Context, _ scoring.Input) (scoring.Result, error) {
		s := 500
		return scoring.Result{Status: scoring.StatusGenerated, Score: &s, ModelVersion: v1, FeatureSchemaVersion: "features-v0"}, nil
	}
	engine := func(score func(context.Context, scoring.Input) (scoring.Result, error)) scoring.Engine {
		return fakeEngine{version: v1, schema: "features-v0", score: score}
	}
	outOfRange := func(n int) func(context.Context, scoring.Input) (scoring.Result, error) {
		return func(ctx context.Context, in scoring.Input) (scoring.Result, error) {
			r, _ := ok(ctx, in)
			r.Score = &n
			return r, nil
		}
	}

	cases := []struct {
		name    string
		engine  scoring.Engine
		model   string
		timeout time.Duration
		reason  string
	}{
		{"unknown model version", engine(ok), "score-test-v2", time.Second, scoring.ReasonModelVersionUnavailable},
		{"engine panics", engine(func(context.Context, scoring.Input) (scoring.Result, error) { panic("boom") }), v1, time.Second, scoring.ReasonEngineFailed},
		{"engine returns an error", engine(func(context.Context, scoring.Input) (scoring.Result, error) {
			return scoring.Result{}, errors.New("model file unreadable")
		}), v1, time.Second, scoring.ReasonEngineFailed},
		{"engine runs past its deadline", engine(func(ctx context.Context, in scoring.Input) (scoring.Result, error) {
			time.Sleep(300 * time.Millisecond)
			return ok(ctx, in)
		}), v1, 20 * time.Millisecond, scoring.ReasonEngineTimeout},
		{"score above 1000", engine(outOfRange(1001)), v1, time.Second, scoring.ReasonEngineFailed},
		{"negative score", engine(outOfRange(-1)), v1, time.Second, scoring.ReasonEngineFailed},
		{"generated without a score", engine(func(ctx context.Context, in scoring.Input) (scoring.Result, error) {
			r, _ := ok(ctx, in)
			r.Score = nil
			return r, nil
		}), v1, time.Second, scoring.ReasonEngineFailed},
		{"claims another model's version", engine(func(ctx context.Context, in scoring.Input) (scoring.Result, error) {
			r, _ := ok(ctx, in)
			r.ModelVersion = scoring.StubModelVersion
			return r, nil
		}), v1, time.Second, scoring.ReasonEngineFailed},
		{"returns NOT_SCORED itself", engine(func(ctx context.Context, in scoring.Input) (scoring.Result, error) {
			return scoring.Result{Status: scoring.StatusNotScored, ModelVersion: v1, FeatureSchemaVersion: "features-v0"}, nil
		}), v1, time.Second, scoring.ReasonEngineFailed},
		{"errored without a reason", engine(func(context.Context, scoring.Input) (scoring.Result, error) {
			return scoring.Result{Status: scoring.StatusErrored, ModelVersion: v1, FeatureSchemaVersion: "features-v0"}, nil
		}), v1, time.Second, scoring.ReasonEngineFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := registry(t, tc.engine)
			in := validInput(t)
			in.RequestedModelVersion = tc.model

			res := reg.Run(context.Background(), in, tc.timeout)
			if res.Status != scoring.StatusErrored || len(res.ReasonCodes) != 1 || res.ReasonCodes[0] != tc.reason {
				t.Fatalf("result %s %v, want ERRORED(%s)", res.Status, res.ReasonCodes, tc.reason)
			}
			if res.Score != nil {
				t.Fatalf("a failed engine produced score %d", *res.Score)
			}
			if res.ModelVersion != tc.model {
				t.Fatalf("the errored result names model %q, want the requested %q", res.ModelVersion, tc.model)
			}
		})
	}
}

func TestRegistryRefusesAmbiguousEngines(t *testing.T) {
	if _, err := scoring.NewRegistry(scoring.StubV0{}, scoring.StubV0{}); err == nil {
		t.Fatal("two engines claiming score-stub-v0 were registered")
	}
	if _, err := scoring.NewRegistry(nil); err == nil {
		t.Fatal("a nil engine was registered")
	}
}

// §27.8 No call on gate failure: for any session whose gates failed, the
// engine is not invoked and the result is NOT_SCORED; for any session whose
// gates did not fail, it is invoked exactly once.
func TestTheEngineIsNeverCalledWhenAGateFailed(t *testing.T) {
	types := []verification.EvidenceType{
		verification.EvidenceDocumentSourceSignature, verification.EvidenceDocumentIntegrity,
		verification.EvidenceDocumentExpiry, verification.EvidenceLiveness, verification.EvidenceIdentityMatch,
	}
	results := []verification.Result{verification.ResultPass, verification.ResultPass, verification.ResultFail, verification.ResultUnknown}
	classes := []verification.ProviderClass{verification.ClassStandIn, verification.ClassStandIn, verification.ClassUnvalidatedModel}
	keys := testKeyring(t, "no-call")

	failed, notFailed := 0, 0
	for seed := uint64(0); seed < 2000; seed++ {
		r := rand.New(rand.NewPCG(seed, 0x67_61_74_65))
		g := passingGates()
		if r.IntN(4) == 0 {
			g.Env = "prod"
		}
		for i := range g.Evidence {
			g.Evidence[i].Result = results[r.IntN(len(results))]
			g.Evidence[i].ProviderClass = classes[r.IntN(len(classes))]
			if r.IntN(10) == 0 {
				g.Evidence[i].ValidUntil = decisionTime.Add(-time.Minute)
			}
		}
		if r.IntN(6) == 0 {
			drop := types[r.IntN(len(types))]
			var kept []gates.Evidence
			for _, e := range g.Evidence {
				if e.Type != drop {
					kept = append(kept, e)
				}
			}
			g.Evidence = kept
		}
		verdict := evaluate(t, g)

		s := &spy{Engine: scoring.StubV0{}}
		c, err := scoring.Compute(context.Background(), registry(t, s), keys, time.Second, g, verdict,
			fixedInstitution, fixedSession, scoring.StubModelVersion)
		if err != nil {
			t.Fatalf("seed %d: Compute: %v", seed, err)
		}

		if verdict.Failed() {
			failed++
			if n := s.calls.Load(); n != 0 {
				t.Fatalf("seed %d: a gate failed and the engine was called %d times", seed, n)
			}
			if c.Result.Status != scoring.StatusNotScored || c.Result.Score != nil {
				t.Fatalf("seed %d: a failed gate produced %s %v, want NOT_SCORED without a score", seed, c.Result.Status, c.Result.Score)
			}
			continue
		}
		notFailed++
		if n := s.calls.Load(); n != 1 {
			t.Fatalf("seed %d: no gate failed and the engine was called %d times, want 1", seed, n)
		}
		if c.Result.Status == scoring.StatusNotScored {
			t.Fatalf("seed %d: NOT_SCORED although no gate failed", seed)
		}
	}
	if failed < 200 || notFailed < 200 {
		t.Fatalf("generator skew: %d failed, %d not failed", failed, notFailed)
	}
}

// §27.2: missing evidence is missing, never a zero.
func TestUnknownEvidenceIsAMissingFeatureNotAZero(t *testing.T) {
	g := passingGates()
	for i := range g.Evidence {
		if g.Evidence[i].Type == verification.EvidenceLiveness {
			g.Evidence[i].Result = verification.ResultUnknown
		}
	}
	verdict := evaluate(t, g)
	if verdict.Failed() {
		t.Fatal("UNKNOWN liveness failed a gate; this test needs it to be merely unknown")
	}

	in := scoring.BuildInput(g, verdict, fixedInstitution, fixedSession, scoring.StubModelVersion)
	for _, f := range in.Features {
		if f.Name == scoring.FeatureLivenessAssurance {
			t.Fatalf("UNKNOWN liveness became feature %+v", f)
		}
	}
	res := registry(t, scoring.StubV0{}).Run(context.Background(), in, time.Second)
	if res.Status != scoring.StatusErrored || res.ReasonCodes[0] != scoring.ReasonMissingFeature || res.Score != nil {
		t.Fatalf("result %s %v score %v, want ERRORED(MISSING_FEATURE) with no score", res.Status, res.ReasonCodes, res.Score)
	}
	if in.EvidenceResults[string(verification.EvidenceLiveness)] != "UNKNOWN" {
		t.Fatalf("the evidence summary hides the unknown result: %v", in.EvidenceResults)
	}
}

// §27.4: the input hash is keyed, stable under reordering, and sensitive to
// every fact it covers.
func TestTheInputHashIsKeyedAndCanonical(t *testing.T) {
	in := validInput(t)
	a, b := testKeyring(t, "bank-a"), testKeyring(t, "bank-b")

	hashA, version, err := scoring.InputHash(a, in)
	if err != nil {
		t.Fatalf("InputHash: %v", err)
	}
	if version != 1 || len(hashA) != 32 {
		t.Fatalf("hash of %d bytes at key version %d", len(hashA), version)
	}
	plain := sha256.Sum256(canonical(t, in))
	if bytes.Equal(hashA, plain[:]) {
		t.Fatal("the input hash is a bare SHA-256; low-entropy inputs could be recovered by enumeration")
	}
	if hashB, _, _ := scoring.InputHash(b, in); bytes.Equal(hashA, hashB) {
		t.Fatal("two keys produced the same input hash")
	}

	reordered := in
	reordered.Features = []scoring.Feature{in.Features[2], in.Features[0], in.Features[1]}
	if h, _, _ := scoring.InputHash(a, reordered); !bytes.Equal(h, hashA) {
		t.Fatal("the same features in another order hashed differently")
	}

	changed := in
	changed.Features = append([]scoring.Feature{}, in.Features...)
	changed.Features[0].ConfidencePPM--
	if h, _, _ := scoring.InputHash(a, changed); bytes.Equal(h, hashA) {
		t.Fatal("a changed confidence did not change the input hash")
	}
	otherModel := in
	otherModel.RequestedModelVersion = "score-v1"
	if h, _, _ := scoring.InputHash(a, otherModel); bytes.Equal(h, hashA) {
		t.Fatal("the requested model version is not covered by the input hash")
	}
}
