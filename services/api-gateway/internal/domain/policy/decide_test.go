package policy_test

import (
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

var decisionTime = time.Date(2026, 9, 17, 12, 0, 0, 0, time.UTC)

func ev(typ verification.EvidenceType, result verification.Result, subject string, reasons ...string) gates.Evidence {
	return gates.Evidence{
		ID: uuid.Must(uuid.NewV7()), Type: typ, Context: "INITIAL_KYC", Result: result, ReasonCodes: reasons,
		ProviderClass: verification.ClassStandIn, ValidUntil: decisionTime.Add(time.Hour), SubjectRef: subject,
	}
}

// session is a complete, all-passing onboarding with room to change one thing.
type session struct {
	in gates.Input
}

func passing() *session {
	return &session{in: gates.Input{
		SessionType: gates.SessionFull, Env: "dev", At: decisionTime, IdentityDocuments: []string{"ovd-1"},
		Evidence: []gates.Evidence{
			ev(verification.EvidenceDocumentSourceSignature, verification.ResultPass, "ovd-1"),
			ev(verification.EvidenceDocumentIntegrity, verification.ResultPass, "ovd-1"),
			ev(verification.EvidenceDocumentExpiry, verification.ResultPass, "ovd-1"),
			ev(verification.EvidenceLiveness, verification.ResultPass, "capture-1"),
			ev(verification.EvidenceIdentityMatch, verification.ResultPass, "capture-1"),
		},
	}}
}

func (s *session) set(typ verification.EvidenceType, result verification.Result, reasons ...string) *session {
	for i := range s.in.Evidence {
		if s.in.Evidence[i].Type == typ {
			s.in.Evidence[i].Result, s.in.Evidence[i].ReasonCodes = result, reasons
		}
	}
	return s
}

func (s *session) drop(typ verification.EvidenceType) *session {
	s.in.Evidence = slices.DeleteFunc(s.in.Evidence, func(e gates.Evidence) bool { return e.Type == typ })
	return s
}

func (s *session) add(e gates.Evidence) *session {
	s.in.Evidence = append(s.in.Evidence, e)
	return s
}

func generated(score int) *policy.ScoreRef {
	return &policy.ScoreRef{ID: uuid.Must(uuid.NewV7()), Status: scoring.StatusGenerated, Score: &score}
}

func withStatus(status scoring.Status) *policy.ScoreRef {
	return &policy.ScoreRef{ID: uuid.Must(uuid.NewV7()), Status: status}
}

func (s *session) input(t testing.TB, score *policy.ScoreRef) policy.Input {
	t.Helper()
	verdict, err := gates.Evaluate(s.in)
	if err != nil {
		t.Fatalf("gates.Evaluate: %v", err)
	}
	return policy.Input{
		SessionType: gates.SessionFull, Subtype: "INITIAL",
		Gates: verdict, Evidence: s.in.Evidence, Score: score,
	}
}

// T-PO-01: every row of §28.4, in order.
func TestEachDecisionRuleRow(t *testing.T) {
	p := devPolicy(t)
	cases := []struct {
		name    string
		input   func(t *testing.T) policy.Input
		outcome policy.Outcome
		rule    policy.Rule
		reasons []string
	}{
		{"R1 gate FAIL rejects even with a perfect score",
			func(t *testing.T) policy.Input {
				return passing().set(verification.EvidenceLiveness, verification.ResultFail).input(t, generated(1000))
			},
			policy.OutcomeRejected, policy.RuleGateFailed, []string{gates.ReasonLivenessFailed}},
		{"R1 with the NOT_SCORED result it produced",
			func(t *testing.T) policy.Input {
				return passing().set(verification.EvidenceDocumentExpiry, verification.ResultFail).input(t, withStatus(scoring.StatusNotScored))
			},
			policy.OutcomeRejected, policy.RuleGateFailed, []string{gates.ReasonDocExpired}},
		{"R1 outranks insufficient evidence",
			func(t *testing.T) policy.Input {
				return passing().set(verification.EvidenceLiveness, verification.ResultFail).
					set(verification.EvidenceIdentityMatch, verification.ResultUnknown, "PROVIDER_UNAVAILABLE").input(t, nil)
			},
			policy.OutcomeRejected, policy.RuleGateFailed, []string{gates.ReasonLivenessFailed}},
		{"R2 required evidence UNKNOWN",
			func(t *testing.T) policy.Input {
				return passing().set(verification.EvidenceLiveness, verification.ResultUnknown, "PROVIDER_UNAVAILABLE").
					input(t, withStatus(scoring.StatusErrored))
			},
			policy.OutcomeManualReview, policy.RuleInsufficientEvidence, []string{"INSUFFICIENT_EVIDENCE", "PROVIDER_UNAVAILABLE"}},
		{"R2 required evidence missing",
			func(t *testing.T) policy.Input {
				return passing().drop(verification.EvidenceIdentityMatch).input(t, withStatus(scoring.StatusErrored))
			},
			policy.OutcomeManualReview, policy.RuleInsufficientEvidence, []string{"EVIDENCE_MISSING", "INSUFFICIENT_EVIDENCE"}},
		{"R2 stale evidence",
			func(t *testing.T) policy.Input {
				s := passing()
				s.in.Evidence[0].ValidUntil = decisionTime.Add(-time.Second)
				return s.input(t, generated(1000))
			},
			policy.OutcomeManualReview, policy.RuleInsufficientEvidence, []string{gates.ReasonEvidenceStale, "INSUFFICIENT_EVIDENCE"}},
		{"R2 outranks a scoring error",
			func(t *testing.T) policy.Input {
				return passing().set(verification.EvidenceLiveness, verification.ResultUnknown, "LOW_QUALITY").
					input(t, withStatus(scoring.StatusErrored))
			},
			policy.OutcomeRejected, policy.RuleInsufficientEvidence, []string{"INSUFFICIENT_EVIDENCE", "LOW_QUALITY"}},
		{"R2 the strictest mapping wins whatever order reasons arrive in",
			func(t *testing.T) policy.Input {
				return passing().set(verification.EvidenceLiveness, verification.ResultUnknown, "INCONCLUSIVE_SIGNAL").
					set(verification.EvidenceIdentityMatch, verification.ResultUnknown, "LOW_QUALITY").input(t, withStatus(scoring.StatusErrored))
			},
			policy.OutcomeRejected, policy.RuleInsufficientEvidence, []string{"INCONCLUSIVE_SIGNAL", "INSUFFICIENT_EVIDENCE", "LOW_QUALITY"}},
		{"R3 scoring errored",
			func(t *testing.T) policy.Input { return passing().input(t, withStatus(scoring.StatusErrored)) },
			policy.OutcomeManualReview, policy.RuleScoringErrored, []string{"SCORING_ERRORED"}},
		{"R4 sanctions hit",
			func(t *testing.T) policy.Input {
				return passing().add(ev(verification.EvidenceSanctionsScreening, verification.ResultFail, "subject")).input(t, generated(1000))
			},
			policy.OutcomeManualReview, policy.RuleConfigured, []string{"SANCTIONS_HIT"}},
		{"R4 sanctions unknown on an optional check",
			func(t *testing.T) policy.Input {
				return passing().add(ev(verification.EvidenceSanctionsScreening, verification.ResultUnknown, "subject", "PROVIDER_TIMEOUT")).
					input(t, generated(1000))
			},
			policy.OutcomeManualReview, policy.RuleConfigured, []string{"SANCTIONS_UNKNOWN"}},
		{"R4 duplicate block and sanctions hit together",
			func(t *testing.T) policy.Input {
				return passing().add(ev(verification.EvidenceSanctionsScreening, verification.ResultFail, "subject")).
					add(ev(verification.EvidenceDuplicateCheck, verification.ResultFail, "subject")).input(t, generated(1000))
			},
			policy.OutcomeManualReview, policy.RuleConfigured, []string{"DUPLICATE_BLOCK_FOUND", "SANCTIONS_HIT"}},
		{"R4 a failure no gate or rule speaks for",
			func(t *testing.T) policy.Input {
				return passing().add(ev(verification.EvidenceBiometricAuth, verification.ResultFail, "capture-1")).input(t, generated(1000))
			},
			policy.OutcomeManualReview, policy.RuleConfigured, []string{"UNHANDLED_EVIDENCE_FAILURE"}},
		{"R4 a forged supporting document no gate evaluates",
			func(t *testing.T) policy.Input {
				return passing().add(ev(verification.EvidenceDocumentSourceSignature, verification.ResultFail, "utility-bill")).
					input(t, generated(1000))
			},
			policy.OutcomeManualReview, policy.RuleConfigured, []string{"UNHANDLED_EVIDENCE_FAILURE"}},
		{"R6 otherwise verified",
			func(t *testing.T) policy.Input { return passing().input(t, generated(1000)) },
			policy.OutcomeVerified, policy.RuleOtherwise, []string{}},
		{"R6 the score does not matter in policy v1",
			func(t *testing.T) policy.Input { return passing().input(t, generated(0)) },
			policy.OutcomeVerified, policy.RuleOtherwise, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.input(t)
			d, err := p.Decide(in)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}
			if d.Outcome != tc.outcome || d.Rule != tc.rule || !slices.Equal(d.ReasonCodes, tc.reasons) {
				t.Fatalf("got %s %s %v, want %s %s %v", d.Outcome, d.Rule, d.ReasonCodes, tc.outcome, tc.rule, tc.reasons)
			}
			if d.PolicyVersion != p.Version() || d.PolicyDigest != p.Digest() || d.Type != policy.TypeOnboarding || d.Basis != policy.BasisAutomated {
				t.Fatalf("decision metadata %+v", d)
			}
			if len(d.GateResults) != 8 {
				t.Fatalf("gate results %v", d.GateResults)
			}
			if in.Score != nil && (d.ScoreResultID == nil || *d.ScoreResultID != in.Score.ID) {
				t.Fatal("the decision does not reference the score result it rests on")
			}
			again, _ := p.Decide(in)
			if !reflect.DeepEqual(again, d) {
				t.Fatal("Decide is not deterministic")
			}
		})
	}
}

// T-PO-02: each insufficient-evidence reason maps to its configured outcome;
// an unlisted one takes the default.
func TestInsufficientEvidenceMapsPerReason(t *testing.T) {
	p := devPolicy(t)
	for reason, want := range map[string]policy.Outcome{
		"PROVIDER_UNAVAILABLE":                     policy.OutcomeManualReview,
		"PROVIDER_TIMEOUT":                         policy.OutcomeManualReview,
		"LOW_QUALITY":                              policy.OutcomeRejected,
		"TRUST_DATA_STALE":                         policy.OutcomeManualReview,
		"INCONCLUSIVE_SIGNAL":                      policy.OutcomeManualReview,
		gates.ReasonUnspecified:                    policy.OutcomeManualReview,
		verification.ReasonProviderRejectedRequest: policy.OutcomeManualReview,
	} {
		t.Run(reason, func(t *testing.T) {
			s := passing()
			if reason == gates.ReasonUnspecified {
				s.set(verification.EvidenceIdentityMatch, verification.ResultUnknown)
			} else {
				s.set(verification.EvidenceIdentityMatch, verification.ResultUnknown, reason)
			}
			d, err := p.Decide(s.input(t, withStatus(scoring.StatusErrored)))
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}
			if d.Outcome != want || !slices.Contains(d.ReasonCodes, reason) {
				t.Fatalf("%s: %s %v, want %s", reason, d.Outcome, d.ReasonCodes, want)
			}
		})
	}
}

func TestDecideRefusesInputsItCannotStandBehind(t *testing.T) {
	p := devPolicy(t)

	if _, err := p.Decide(passing().input(t, nil)); err == nil {
		t.Fatal("a decision without a score result was made although no gate failed")
	}
	if _, err := p.Decide(passing().input(t, withStatus(scoring.StatusNotScored))); err == nil {
		t.Fatal("NOT_SCORED was accepted although no gate failed")
	}

	in := passing().input(t, generated(1000))
	in.Gates.Outcomes = in.Gates.Outcomes[:len(in.Gates.Outcomes)-1]
	if _, err := p.Decide(in); err == nil {
		t.Fatal("a decision was made with a policy gate that never ran")
	}

	in = passing().input(t, generated(1000))
	in.Subtype = "CDD_REFRESH"
	if _, err := p.Decide(in); err == nil {
		t.Fatal("a decision was made for a context the policy does not configure")
	}
}

// T-SC-06: for any session with a failed gate, the outcome is REJECTED whatever
// the score result says. And the converse the whole design rests on: VERIFIED
// only ever comes with every gate and required check passing and no FAIL at all.
func TestAFailedGateAlwaysRejectsAndVerifiedIsNeverLoose(t *testing.T) {
	p := devPolicy(t)
	types := []verification.EvidenceType{
		verification.EvidenceDocumentSourceSignature, verification.EvidenceDocumentIntegrity,
		verification.EvidenceDocumentExpiry, verification.EvidenceLiveness, verification.EvidenceIdentityMatch,
		verification.EvidenceSanctionsScreening, verification.EvidenceDuplicateCheck, verification.EvidenceBiometricAuth,
	}
	results := []verification.Result{verification.ResultPass, verification.ResultPass, verification.ResultPass, verification.ResultFail, verification.ResultUnknown}
	reasons := []string{"PROVIDER_UNAVAILABLE", "LOW_QUALITY", "TRUST_DATA_STALE", "SOMETHING_ELSE"}
	statuses := []scoring.Status{scoring.StatusGenerated, scoring.StatusErrored, scoring.StatusNotScored}

	var rejectedByGate, verified int
	for seed := uint64(0); seed < 5000; seed++ {
		r := rand.New(rand.NewPCG(seed, 0x70_6f_6c))
		s := passing()
		// A third of sessions start complete and passing, so the VERIFIED side
		// of the property is exercised as hard as the REJECTED side.
		nearPassing := r.IntN(3) == 0
		if !nearPassing {
			s.in.Evidence = nil
		}
		for _, typ := range types {
			if nearPassing && r.IntN(4) != 0 {
				continue
			}
			for n := r.IntN(3); n > 0; n-- {
				subject := "ovd-1"
				if r.IntN(4) == 0 {
					subject = "supporting-doc"
				}
				e := ev(typ, results[r.IntN(len(results))], subject)
				if e.Result == verification.ResultUnknown {
					e.ReasonCodes = []string{reasons[r.IntN(len(reasons))]}
				}
				if r.IntN(15) == 0 {
					e.ValidUntil = decisionTime.Add(-time.Minute)
				}
				s.add(e)
			}
		}
		in := s.input(t, nil)
		score := r.IntN(1001)
		in.Score = &policy.ScoreRef{ID: uuid.Must(uuid.NewV7()), Status: statuses[r.IntN(len(statuses))], Score: &score}

		d, err := p.Decide(in)
		if in.Gates.Failed() {
			rejectedByGate++
			if err != nil {
				t.Fatalf("seed %d: a failed gate did not produce a decision: %v", seed, err)
			}
			if d.Outcome != policy.OutcomeRejected || d.Rule != policy.RuleGateFailed {
				t.Fatalf("seed %d: a gate failed and the outcome was %s by %s (score %s %d)", seed, d.Outcome, d.Rule, in.Score.Status, score)
			}
			continue
		}
		if err != nil {
			if in.Score.Status == scoring.StatusNotScored {
				continue // refused, correctly: NOT_SCORED without a failed gate
			}
			t.Fatalf("seed %d: Decide: %v", seed, err)
		}
		if d.Outcome != policy.OutcomeVerified {
			continue
		}
		verified++
		if !in.Gates.Passed() {
			t.Fatalf("seed %d: VERIFIED with a gate not passing", seed)
		}
		if in.Score.Status != scoring.StatusGenerated {
			t.Fatalf("seed %d: VERIFIED with score result %s", seed, in.Score.Status)
		}
		for _, e := range in.Evidence {
			if e.Result == verification.ResultFail {
				t.Fatalf("seed %d: VERIFIED with FAIL evidence %s on %s", seed, e.Type, e.SubjectRef)
			}
		}
	}
	t.Logf("%d rejected by gate, %d verified", rejectedByGate, verified)
	if rejectedByGate < 500 || verified < 50 {
		t.Fatalf("generator skew: %d rejected by gate, %d verified", rejectedByGate, verified)
	}
}

// T-PO-03 and the other resolution guards.
func TestReviewResolutionIsBounded(t *testing.T) {
	p := devPolicy(t)
	gatesOf := func(s *session) gates.Results { return s.input(t, nil).Gates }
	base := func() policy.Resolution {
		return policy.Resolution{
			SessionType: gates.SessionFull, Subtype: "INITIAL",
			Outcome: policy.OutcomeVerified, ReasonCodes: []string{"MANUAL_DOCUMENT_CHECK"},
			ReviewerID: "rev_2", SessionCreatedBy: "prin_1",
			Gates:        gatesOf(passing().set(verification.EvidenceLiveness, verification.ResultUnknown, "PROVIDER_UNAVAILABLE")),
			PriorOutcome: policy.OutcomeManualReview,
		}
	}

	d, err := p.Resolve(base())
	if err != nil {
		t.Fatalf("a reviewer resolving insufficient evidence was refused: %v", err)
	}
	if d.Type != policy.TypeManualReviewResolution || d.Basis != policy.BasisManualReview || d.Outcome != policy.OutcomeVerified {
		t.Fatalf("resolution %+v", d)
	}

	refused := []struct {
		name   string
		mutate func(*policy.Resolution)
		code   fsm.Code
	}{
		{"VERIFIED over a failed gate", func(r *policy.Resolution) {
			r.Gates = gatesOf(passing().set(verification.EvidenceIdentityMatch, verification.ResultFail))
		}, fsm.CodePreconditionFailed},
		{"prior decision not in review", func(r *policy.Resolution) { r.PriorOutcome = policy.OutcomeRejected }, fsm.CodeConflict},
		{"resolving back into review", func(r *policy.Resolution) { r.Outcome = policy.OutcomeManualReview }, fsm.CodePreconditionFailed},
		{"no reason codes", func(r *policy.Resolution) { r.ReasonCodes = nil }, fsm.CodePreconditionFailed},
		{"four eyes: reviewer created the session", func(r *policy.Resolution) { r.ReviewerID = r.SessionCreatedBy }, fsm.CodePreconditionFailed},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			r := base()
			tc.mutate(&r)
			if _, err := p.Resolve(r); !fsm.IsCode(err, tc.code) {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}

	// REJECTED over a failed gate is simply agreeing with it.
	r := base()
	r.Outcome = policy.OutcomeRejected
	r.Gates = gatesOf(passing().set(verification.EvidenceIdentityMatch, verification.ResultFail))
	if _, err := p.Resolve(r); err != nil {
		t.Fatalf("REJECTED over a failed gate was refused: %v", err)
	}

	// Property: whatever else is true, VERIFIED over any failed gate is refused.
	for seed := uint64(0); seed < 1000; seed++ {
		rng := rand.New(rand.NewPCG(seed, 0x72_65_76))
		s := passing()
		for i := range s.in.Evidence {
			s.in.Evidence[i].Result = []verification.Result{verification.ResultPass, verification.ResultFail, verification.ResultUnknown}[rng.IntN(3)]
		}
		res := base()
		res.Gates = gatesOf(s)
		_, err := p.Resolve(res)
		if res.Gates.Failed() && err == nil {
			t.Fatalf("seed %d: a reviewer verified a session with a failed gate", seed)
		}
		if !res.Gates.Failed() && err != nil {
			t.Fatalf("seed %d: a resolution without a failed gate was refused: %v", seed, err)
		}
	}
}

// Rules combine to the strictest outcome, whichever fires first.
func TestTheStrictestRuleOutcomeWins(t *testing.T) {
	raw := strings.Replace(string(devPolicyBytes(t)), "sanctions_hit: MANUAL_REVIEW", "sanctions_hit: REJECTED", 1)
	p, err := policy.Parse([]byte(raw), "dev")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	in := passing().
		add(ev(verification.EvidenceDuplicateCheck, verification.ResultFail, "subject")).
		add(ev(verification.EvidenceSanctionsScreening, verification.ResultFail, "subject")).
		input(t, generated(1000))
	d, err := p.Decide(in)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if d.Outcome != policy.OutcomeRejected || !slices.Equal(d.ReasonCodes, []string{"DUPLICATE_BLOCK_FOUND", "SANCTIONS_HIT"}) {
		t.Fatalf("got %s %v, want REJECTED with both reasons", d.Outcome, d.ReasonCodes)
	}
}
