package policy

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Outcome is an onboarding decision outcome.
type Outcome string

const (
	OutcomeVerified     Outcome = "VERIFIED"
	OutcomeManualReview Outcome = "MANUAL_REVIEW"
	OutcomeRejected     Outcome = "REJECTED"
	// OutcomeStepUp asks the customer for one more thing rather than queueing
	// them for a human (P2.5). It is the automated middle: milder than manual
	// review, because nobody has to look at it, and stricter than verified,
	// because the session does not proceed until the evidence arrives.
	//
	// It can only come from evidence that is missing or UNKNOWN. A hard gate
	// failure returns REJECTED before this is ever reached, and that is
	// structural rather than a rule: a failed source signature is not something
	// more evidence fixes.
	OutcomeStepUp Outcome = "STEP_UP_REQUIRED"
)

// severity orders outcomes so that combining several never lets a milder one
// win: REJECTED over MANUAL_REVIEW over VERIFIED.
func (o Outcome) severity() int {
	switch o {
	case OutcomeRejected, OutcomeReject:
		return 4
	case OutcomeManualReview:
		return 3
	case OutcomeStepUp:
		return 2
	case OutcomeVerified, OutcomeAccept:
		return 1
	}
	return 0
}

// stricter is the default precedence: the severest outcome wins a conflict.
// It is used where no frozen context is at hand; a decision made under a
// policy uses that policy's own precedence through wins().
func stricter(a, b Outcome) Outcome {
	if b.severity() > a.severity() {
		return b
	}
	return a
}

// wins resolves a conflict under the context's own precedence (P2.6). A policy
// that declares none ranks outcomes by severity, which is what Phase 1 did, so
// an existing policy decides exactly as it did before.
func (c *Context) wins(a, b Outcome) Outcome {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	ra, rb := c.Precedence(a), c.Precedence(b)
	if ra == 0 && rb == 0 {
		return stricter(a, b)
	}
	if rb > ra {
		return b
	}
	return a
}

// DecisionType says what produced a decision.
type DecisionType string

const (
	TypeOnboarding             DecisionType = "ONBOARDING"
	TypeManualReviewResolution DecisionType = "MANUAL_REVIEW_RESOLUTION"
	TypePreDisclosure          DecisionType = "PRE_DISCLOSURE"
)

// Basis says who decided.
type Basis string

const (
	BasisAutomated    Basis = "AUTOMATED"
	BasisManualReview Basis = "MANUAL_REVIEW"
)

// Rule identifies the §28.4 row that produced an automated decision.
type Rule string

const (
	RuleGateFailed           Rule = "R1_HARD_GATE_FAILED"
	RuleInsufficientEvidence Rule = "R2_INSUFFICIENT_EVIDENCE"
	RuleScoringErrored       Rule = "R3_SCORING_ERRORED"
	RuleConfigured           Rule = "R4_POLICY_RULE"
	RuleOtherwise            Rule = "R6_OTHERWISE"
	RuleReviewerResolution   Rule = "REVIEWER_RESOLUTION"
)

// Reason codes.
const (
	ReasonInsufficientEvidence       = "INSUFFICIENT_EVIDENCE"
	ReasonScoringErrored             = "SCORING_ERRORED"
	ReasonDuplicateBlockFound        = "DUPLICATE_BLOCK_FOUND"
	ReasonSanctionsHit               = "SANCTIONS_HIT"
	ReasonSanctionsUnknown           = "SANCTIONS_UNKNOWN"
	ReasonUnhandledEvidenceFailure   = "UNHANDLED_EVIDENCE_FAILURE"
	ReasonGateFailedCannotVerify     = "GATE_FAILED_CANNOT_VERIFY"
	ReasonReviewerIsSessionCreator   = "REVIEWER_IS_SESSION_CREATOR"
	ReasonPriorDecisionNotInReview   = "PRIOR_DECISION_NOT_IN_REVIEW"
	ReasonResolutionNeedsReasonCodes = "RESOLUTION_NEEDS_REASON_CODES"
)

var ruleReasons = map[string]string{
	RuleDuplicateBlockFound: ReasonDuplicateBlockFound,
	RuleSanctionsHit:        ReasonSanctionsHit,
	RuleSanctionsUnknown:    ReasonSanctionsUnknown,
}

// ScoreRef is what policy needs to know about a score result.
type ScoreRef struct {
	ID     uuid.UUID
	Status scoring.Status
	Score  *int
}

// Input is everything an automated decision rests on.
type Input struct {
	SessionType string
	Subtype     string
	Gates       gates.Results
	// Evidence is the session's live evidence: the same records the gates saw.
	Evidence []gates.Evidence
	// Score is the session's current score result. Required whenever no gate
	// failed, because the session only decides after scoring.
	Score *ScoreRef
	// SubjectConflict is set when the session could not reserve its person
	// immediately before deciding, because another block holds them. It names
	// the kind of duplicate (identityblock.DuplicateKind). A VERIFIED outcome is
	// recorded only while the reservation is held, so it can always be applied:
	// a VERIFIED decision is never superseded (§30.19).
	SubjectConflict string
}

// Decision is a decision before it is recorded.
type Decision struct {
	Type          DecisionType
	Outcome       Outcome
	Rule          Rule
	ReasonCodes   []string
	GateResults   map[gates.ID]verification.Result
	ScoreResultID *uuid.UUID
	PolicyVersion string
	PolicyDigest  string
	Basis         Basis
}

// Decide applies §28.4 in order. It is pure: no clock, no I/O, nothing that
// is not in its arguments.
func (p *Policy) Decide(in Input) (Decision, error) {
	ctx, err := p.Context(in.SessionType, in.Subtype)
	if err != nil {
		return Decision{}, err
	}
	d := Decision{
		Type: TypeOnboarding, Basis: BasisAutomated,
		PolicyVersion: p.version, PolicyDigest: p.digest,
	}
	if d.GateResults, err = gateResults(ctx, in.Gates); err != nil {
		return Decision{}, err
	}
	if in.Score != nil {
		id := in.Score.ID
		d.ScoreResultID = &id
	}

	// 1. Any hard gate FAIL: REJECTED, whatever else is true.
	if in.Gates.Failed() {
		d.Outcome, d.Rule = OutcomeRejected, RuleGateFailed
		d.ReasonCodes = normalise(in.Gates.ReasonCodes(verification.ResultFail))
		return d, nil
	}

	switch {
	case in.Score == nil:
		return Decision{}, errors.New("policy: no gate failed, so the session must have been scored before deciding")
	case in.Score.Status == scoring.StatusNotScored:
		return Decision{}, errors.New("policy: the score result says a gate failed, but no gate result did")
	}

	// 2. Required evidence UNKNOWN or missing.
	if unknown := insufficientReasons(ctx, in); len(unknown) > 0 {
		// Each reason maps to an outcome, or to the default; the strictest wins.
		outcome := Outcome("")
		for _, reason := range unknown {
			mapped, ok := ctx.insufficient[reason]
			if !ok {
				mapped = ctx.insufficient["default"]
			}
			outcome = ctx.wins(outcome, mapped)
		}
		d.Outcome, d.Rule = outcome, RuleInsufficientEvidence
		d.ReasonCodes = normalise(append([]string{ReasonInsufficientEvidence}, unknown...))
		return d, nil
	}

	// 3. The engine failed.
	if in.Score.Status == scoring.StatusErrored {
		d.Outcome, d.Rule, d.ReasonCodes = OutcomeManualReview, RuleScoringErrored, []string{ReasonScoringErrored}
		return d, nil
	}

	// 4. Configured rules, and any failure nothing accounts for.
	outcome, reasons := Outcome(""), []string(nil)
	for _, name := range sortedKeys(ctx.rules) {
		if ruleFires(name, in.Evidence) {
			outcome = ctx.wins(outcome, ctx.rules[name])
			reasons = append(reasons, ruleReasons[name])
			if name == RuleDuplicateBlockFound {
				reasons = append(reasons, duplicateKinds(in.Evidence)...)
			}
		}
	}
	if in.SubjectConflict != "" {
		// The configured route for a duplicate, and review when there is none:
		// a person another block holds is never verified by omission.
		route, ok := ctx.rules[RuleDuplicateBlockFound]
		if !ok {
			route = OutcomeManualReview
		}
		outcome = ctx.wins(outcome, route)
		reasons = append(reasons, ReasonDuplicateBlockFound, in.SubjectConflict)
	}
	if unhandled(ctx, in.Gates, in.Evidence) {
		// Evidence that says FAIL and that neither a gate nor a rule speaks for
		// cannot be read as a pass by omission.
		outcome = ctx.wins(outcome, OutcomeManualReview)
		reasons = append(reasons, ReasonUnhandledEvidenceFailure)
	}
	if outcome != "" {
		d.Outcome, d.Rule, d.ReasonCodes = outcome, RuleConfigured, normalise(reasons)
		return d, nil
	}

	// 5. use_score is fixed to false in policy v1; the schema refuses anything else.

	// 6. Otherwise.
	d.Outcome, d.Rule, d.ReasonCodes = OutcomeVerified, RuleOtherwise, []string{}
	return d, nil
}

// gateResults checks that every gate the policy enforces was evaluated.
func gateResults(ctx *Context, r gates.Results) (map[gates.ID]verification.Result, error) {
	out := map[gates.ID]verification.Result{}
	for _, o := range r.Outcomes {
		out[o.Gate] = o.Result
	}
	for _, g := range ctx.Gates {
		if _, ok := out[g]; !ok {
			return nil, fmt.Errorf("policy: gate %s was not evaluated; a decision cannot rest on a gate that did not run", g)
		}
	}
	return out, nil
}

// insufficientReasons collects why required evidence is not conclusive: the
// reasons of UNKNOWN gates, and of required checks that are UNKNOWN or absent.
func insufficientReasons(ctx *Context, in Input) []string {
	var reasons []string
	for _, o := range in.Gates.Outcomes {
		if o.Result == verification.ResultUnknown {
			reasons = append(reasons, orUnspecified(o.ReasonCodes)...)
		}
	}
	for _, check := range ctx.RequiredChecks {
		records := ofType(in.Evidence, check)
		if len(records) == 0 {
			reasons = append(reasons, gates.ReasonEvidenceMissing)
			continue
		}
		for _, e := range records {
			if e.Result == verification.ResultUnknown {
				reasons = append(reasons, orUnspecified(e.ReasonCodes)...)
			}
		}
	}
	return normalise(reasons)
}

// orUnspecified names an UNKNOWN that carried no reason, so the
// insufficient-evidence default still applies to it visibly.
func orUnspecified(reasons []string) []string {
	if len(reasons) == 0 {
		return []string{gates.ReasonUnspecified}
	}
	return reasons
}

func ruleFires(name string, evidence []gates.Evidence) bool {
	switch name {
	case RuleDuplicateBlockFound:
		return anyResult(evidence, verification.EvidenceDuplicateCheck, verification.ResultFail)
	case RuleSanctionsHit:
		return anyResult(evidence, verification.EvidenceSanctionsScreening, verification.ResultFail)
	case RuleSanctionsUnknown:
		return anyResult(evidence, verification.EvidenceSanctionsScreening, verification.ResultUnknown)
	}
	return false
}

// unhandled reports a FAIL that no gate evaluated and no configured rule
// reads. The test is per record, not per type: a failed signature on a
// supporting document no gate looks at is still a failed signature.
func unhandled(ctx *Context, verdict gates.Results, evidence []gates.Evidence) bool {
	evaluated := map[uuid.UUID]bool{}
	for _, o := range verdict.Outcomes {
		for _, id := range o.EvidenceIDs {
			evaluated[id] = true
		}
	}
	for _, e := range evidence {
		if e.Result != verification.ResultFail || evaluated[e.ID] {
			continue
		}
		covered := false
		for name := range ctx.rules {
			if ruleEvidence[name] == e.Type && name != RuleSanctionsUnknown {
				covered = true
			}
		}
		if !covered {
			return true
		}
	}
	return false
}

// duplicateKinds carries a failed duplicate check's classification onto the
// decision, so a reviewer sees which kind of duplicate it is.
func duplicateKinds(evidence []gates.Evidence) []string {
	var out []string
	for _, e := range evidence {
		if e.Type != verification.EvidenceDuplicateCheck || e.Result != verification.ResultFail {
			continue
		}
		for _, r := range e.ReasonCodes {
			if r != ReasonDuplicateBlockFound {
				out = append(out, r)
			}
		}
	}
	return out
}

func anyResult(evidence []gates.Evidence, t verification.EvidenceType, r verification.Result) bool {
	for _, e := range evidence {
		if e.Type == t && e.Result == r {
			return true
		}
	}
	return false
}

func ofType(evidence []gates.Evidence, t verification.EvidenceType) []gates.Evidence {
	var out []gates.Evidence
	for _, e := range evidence {
		if e.Type == t {
			out = append(out, e)
		}
	}
	return out
}

// Resolution is a reviewer's resolution of a session in manual review.
type Resolution struct {
	SessionType string
	Subtype     string
	Outcome     Outcome
	ReasonCodes []string
	ReviewerID  string
	// SessionCreatedBy is checked against the reviewer when the policy
	// requires four eyes.
	SessionCreatedBy string
	// Gates are evaluated at resolution time, over the evidence as it stands
	// now, including anything attached during review.
	Gates         gates.Results
	PriorOutcome  Outcome
	ScoreResultID *uuid.UUID
}

// Resolve turns a reviewer's resolution into a decision, or refuses it.
//
// A reviewer can hold judgment where evidence is insufficient; a reviewer
// cannot overrule a hard gate. Resolving VERIFIED while any gate FAILs is
// refused, however the reviewer came to believe otherwise.
func (p *Policy) Resolve(r Resolution) (Decision, error) {
	ctx, err := p.Context(r.SessionType, r.Subtype)
	if err != nil {
		return Decision{}, err
	}
	switch {
	case r.PriorOutcome != OutcomeManualReview:
		return Decision{}, fsm.Conflict("%s: the current decision is %s, not MANUAL_REVIEW", ReasonPriorDecisionNotInReview, r.PriorOutcome)
	case r.Outcome != OutcomeVerified && r.Outcome != OutcomeRejected:
		return Decision{}, fsm.PreconditionFailed("RESOLUTION_OUTCOME_INVALID", "a review resolves to VERIFIED or REJECTED, not %q", r.Outcome)
	case len(r.ReasonCodes) == 0:
		return Decision{}, fsm.PreconditionFailed(ReasonResolutionNeedsReasonCodes, "a resolution must say why")
	case strings.TrimSpace(r.ReviewerID) == "":
		return Decision{}, errors.New("policy: a resolution needs a reviewer")
	case ctx.FourEyes && r.ReviewerID == r.SessionCreatedBy:
		return Decision{}, fsm.PreconditionFailed(ReasonReviewerIsSessionCreator, "four-eyes policy: the reviewer created this session")
	}

	results, err := gateResults(ctx, r.Gates)
	if err != nil {
		return Decision{}, err
	}
	if r.Outcome == OutcomeVerified && r.Gates.Failed() {
		return Decision{}, fsm.PreconditionFailed(ReasonGateFailedCannotVerify, "a hard gate failed: %v", r.Gates.ReasonCodes(verification.ResultFail))
	}

	return Decision{
		Type: TypeManualReviewResolution, Basis: BasisManualReview,
		Outcome: r.Outcome, Rule: RuleReviewerResolution, ReasonCodes: normalise(r.ReasonCodes),
		GateResults: results, ScoreResultID: r.ScoreResultID,
		PolicyVersion: p.version, PolicyDigest: p.digest,
	}, nil
}

func normalise(in []string) []string {
	out := []string{}
	for _, s := range in {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
