package policy_test

import (
	"math/rand"
	"strings"
	"testing"

	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// P2.8: properties, not examples.
//
// A property says something about *every* input, so it keeps holding as the
// system changes under it. These are stated now, against score-stub-v0, so
// they are in place before a real model arrives in Phase 3 and makes them
// expensive to add.

// Property: a hard-gate failure can never be scored away.
//
// This is the one that matters most. A hard gate is the system's statement that
// something is disqualifying — an unsigned document, a failed liveness check —
// and a score is a number. If a high enough number could overrule a hard gate,
// every other control in the system would be advisory.
//
// Asserted over every hard gate, every result that is not PASS, and a perfect
// score: the outcome is never VERIFIED.
func TestPropertyNoScoreOverrulesAHardGate(t *testing.T) {
	perfect := 1000
	hardGates := []verification.EvidenceType{
		verification.EvidenceDocumentSourceSignature,
		verification.EvidenceDocumentIntegrity,
		verification.EvidenceDocumentExpiry,
		verification.EvidenceLiveness,
		verification.EvidenceIdentityMatch,
	}
	results := []verification.Result{verification.ResultFail, verification.ResultUnknown}

	for _, gate := range hardGates {
		for _, result := range results {
			s := passing().set(gate, result, "PROPERTY_PROBE")
			score := &policy.ScoreRef{ID: withStatus(scoring.StatusGenerated).ID,
				Status: scoring.StatusGenerated, Score: &perfect}
			d, err := devPolicy(t).Decide(s.input(t, score))
			if err != nil {
				t.Fatalf("%s %s: Decide: %v", gate, result, err)
			}
			if d.Outcome == policy.OutcomeVerified {
				t.Fatalf("%s %s with a score of %d was VERIFIED under rule %s; "+
					"a number must not overrule a hard gate", gate, result, perfect, d.Rule)
			}
		}
	}
}

// Property: a decision never depends on a score the engine did not produce.
//
// Whatever the score's status, the outcome is one of the three the policy
// knows, carries a rule, and carries at least one reason unless it verified.
// A decision with no rule cannot be reviewed, and one with no reason cannot be
// explained to the person it is about.
func TestPropertyEveryDecisionCarriesARuleAndItsReasons(t *testing.T) {
	seed := int64(20261002)
	rng := rand.New(rand.NewSource(seed))
	statuses := []scoring.Status{scoring.StatusGenerated, scoring.StatusErrored}

	for i := range 200 {
		s := passing()
		// A random subset of the evidence degraded.
		for _, typ := range []verification.EvidenceType{
			verification.EvidenceDocumentSourceSignature, verification.EvidenceLiveness,
			verification.EvidenceIdentityMatch, verification.EvidenceSanctionsScreening,
			verification.EvidenceDuplicateCheck,
		} {
			switch rng.Intn(3) {
			case 1:
				s = s.set(typ, verification.ResultFail, "PROPERTY_PROBE")
			case 2:
				s = s.set(typ, verification.ResultUnknown, "PROPERTY_PROBE")
			}
		}
		status := statuses[rng.Intn(len(statuses))]
		ref := &policy.ScoreRef{ID: withStatus(status).ID, Status: status}
		if status == scoring.StatusGenerated {
			v := rng.Intn(1001)
			ref.Score = &v
		}

		d, err := devPolicy(t).Decide(s.input(t, ref))
		if err != nil {
			t.Fatalf("iteration %d (seed %d): Decide: %v", i, seed, err)
		}
		switch d.Outcome {
		case policy.OutcomeVerified, policy.OutcomeManualReview, policy.OutcomeRejected:
		default:
			t.Fatalf("iteration %d (seed %d): outcome %q is not one of the three", i, seed, d.Outcome)
		}
		if d.Rule == "" {
			t.Fatalf("iteration %d (seed %d): %s with no rule — nothing to review", i, seed, d.Outcome)
		}
		if d.Outcome != policy.OutcomeVerified && len(d.ReasonCodes) == 0 {
			t.Fatalf("iteration %d (seed %d): %s under %s with no reason — nothing to tell the customer",
				i, seed, d.Outcome, d.Rule)
		}
	}
}

// Property: a decision is a pure function of its input.
//
// The same facts decided twice give the same outcome, rule and reasons, in the
// same order. Phase 1 relies on this for reproducibility: a decision is
// re-derivable from what was recorded, which is what makes an audit answerable
// rather than merely complete.
func TestPropertyDecidingTwiceGivesTheSameAnswer(t *testing.T) {
	seed := int64(20261003)
	rng := rand.New(rand.NewSource(seed))
	for i := range 100 {
		s := passing()
		for _, typ := range []verification.EvidenceType{
			verification.EvidenceLiveness, verification.EvidenceIdentityMatch,
			verification.EvidenceSanctionsScreening,
		} {
			if rng.Intn(2) == 1 {
				s = s.set(typ, verification.ResultUnknown, "PROPERTY_PROBE")
			}
		}
		v := rng.Intn(1001)
		ref := &policy.ScoreRef{ID: withStatus(scoring.StatusGenerated).ID,
			Status: scoring.StatusGenerated, Score: &v}
		in := s.input(t, ref)

		first, err := devPolicy(t).Decide(in)
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		second, err := devPolicy(t).Decide(in)
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if first.Outcome != second.Outcome || first.Rule != second.Rule ||
			len(first.ReasonCodes) != len(second.ReasonCodes) {
			t.Fatalf("iteration %d (seed %d): %+v then %+v", i, seed, first, second)
		}
		for j := range first.ReasonCodes {
			if first.ReasonCodes[j] != second.ReasonCodes[j] {
				t.Fatalf("iteration %d: reasons %v then %v", i, first.ReasonCodes, second.ReasonCodes)
			}
		}
	}
}

// P2.6: the precedence is configurable, and configuring it changes the answer.
//
// Two pieces of evidence come back UNKNOWN for different reasons, and the
// policy maps those reasons to different outcomes — LOW_QUALITY to REJECTED,
// PROVIDER_UNAVAILABLE to MANUAL_REVIEW. Policy v1 always took the severest,
// so the customer was rejected because one check was blurry while another was
// merely unavailable. An institution may reasonably prefer the opposite.
//
// The test asserts both directions, because a configurable precedence that
// cannot change the outcome is not configurable.
func TestTheOutcomePrecedenceIsConfigurable(t *testing.T) {
	degraded := func() *session {
		return passing().
			set(verification.EvidenceLiveness, verification.ResultUnknown, "LOW_QUALITY").
			set(verification.EvidenceIdentityMatch, verification.ResultUnknown, "PROVIDER_UNAVAILABLE")
	}

	// The default: the severest outcome wins, exactly as policy v1 decided.
	d, err := devPolicy(t).Decide(degraded().input(t, withStatus(scoring.StatusGenerated)))
	if err != nil {
		t.Fatalf("Decide under the default precedence: %v", err)
	}
	if d.Outcome != policy.OutcomeRejected {
		t.Fatalf("by default the outcome is %s under %s, want REJECTED", d.Outcome, d.Rule)
	}

	// The same facts under a policy that ranks review above rejection.
	raw := strings.Replace(string(devPolicyBytes(t)), "    scoring:\n",
		"    precedence: [MANUAL_REVIEW, REJECTED, VERIFIED]\n    scoring:\n", 1)
	ranked, err := policy.Parse([]byte(raw), "dev")
	if err != nil {
		t.Fatalf("a policy declaring a precedence was refused: %v", err)
	}
	d, err = ranked.Decide(degraded().input(t, withStatus(scoring.StatusGenerated)))
	if err != nil {
		t.Fatalf("Decide under the declared precedence: %v", err)
	}
	if d.Outcome != policy.OutcomeManualReview {
		t.Fatalf("under a precedence that ranks review first the outcome is %s under %s, want MANUAL_REVIEW",
			d.Outcome, d.Rule)
	}
	// Whichever way it is ranked, the reasons still say what happened.
	if len(d.ReasonCodes) == 0 {
		t.Fatal("the decision carries no reasons")
	}
}

// P2.6: a valid weight set loads and is readable, frozen with the rest of the
// policy. Nothing scores with it yet — score-stub-v0 has no weights by design
// (§27.7) — which is the point: a weight set that is wrong is refused when it
// is written rather than discovered when a model is trained on it.
func TestAValidWeightSetIsFrozenWithThePolicy(t *testing.T) {
	raw := strings.Replace(string(devPolicyBytes(t)), "      use_score: false",
		"      use_score: false\n      weights:\n"+
			"        document_authenticity: 400000\n"+
			"        liveness_assurance: 400000\n"+
			"        identity_assurance: 200000", 1)
	p, err := policy.Parse([]byte(raw), "dev")
	if err != nil {
		t.Fatalf("a valid weight set was refused: %v", err)
	}
	c, err := p.Context("ONBOARDING_FULL", "INITIAL")
	if err != nil {
		t.Fatalf("Context: %v", err)
	}
	weights := c.Weights()
	total := 0
	for _, w := range weights {
		total += w
	}
	if total != scoring.MaxPPM {
		t.Fatalf("the frozen weights sum to %d, not %d", total, scoring.MaxPPM)
	}
	if weights["liveness_assurance"] != 400000 {
		t.Fatalf("liveness_assurance weighs %d", weights["liveness_assurance"])
	}
	// The copy handed out is not the policy's own map: a caller cannot
	// reweigh a frozen policy.
	weights["liveness_assurance"] = 1
	if c.Weights()["liveness_assurance"] != 400000 {
		t.Fatal("Weights() handed out the policy's own map")
	}
	// A context that declares none has none, rather than inventing a default.
	plain, err := devPolicy(t).Context("ONBOARDING_FULL", "INITIAL")
	if err != nil {
		t.Fatalf("Context: %v", err)
	}
	if len(plain.Weights()) != 0 {
		t.Fatalf("a policy with no weights reports %v", plain.Weights())
	}
}
