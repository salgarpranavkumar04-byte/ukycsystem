package policy_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/verification"
)

var accepted = uuid.MustParse("0192f000-0000-7000-8000-00000000b001")

func relying(t *testing.T) policy.Relying {
	t.Helper()
	r, ok := devPolicy(t).Relying()
	if !ok {
		t.Fatal("the dev policy has no relying section")
	}
	return r
}

// The relying section as written: who is accepted for what, what kind of
// evidence, and how stale a status may be.
func TestTheRelyingSectionLoads(t *testing.T) {
	r := relying(t)
	if !r.Accepts("ACCOUNT_OPENING", uuid.Must(uuid.NewV7())) {
		t.Fatal("a wildcard purpose accepted no issuer")
	}
	if !r.Accepts("LOAN_ORIGINATION", accepted) || r.Accepts("LOAN_ORIGINATION", uuid.Must(uuid.NewV7())) {
		t.Fatal("a listed purpose accepts the wrong issuers")
	}
	if r.Accepts("INSURANCE_ONBOARDING", accepted) {
		t.Fatal("a purpose the policy does not mention accepted an issuer")
	}
	if !r.AllowsClass(verification.ClassValidated) || r.AllowsClass(verification.ProviderClass("MADE_UP")) {
		t.Fatal("provider classes are not as written")
	}
	if r.AcceptRelianceBasis || r.MaxStatusAge != 15*time.Minute {
		t.Fatalf("reliance %v, status age %s", r.AcceptRelianceBasis, r.MaxStatusAge)
	}
	// A copy, not the policy's own.
	r.AcceptedIssuers["ACCOUNT_OPENING"][0] = "changed"
	if again := relying(t); again.AcceptedIssuers["ACCOUNT_OPENING"][0] != "*" {
		t.Fatal("a caller changed the policy's accepted issuers")
	}
}

// §28.4's transfer table, row by row. The decision is metadata only, and it
// never says anything about the person.
func TestPreDisclosureAppliesTheTransferTable(t *testing.T) {
	p := devPolicy(t)
	good := policy.PreDisclosureInput{
		Purpose: "ACCOUNT_OPENING", Issuer: accepted, Trusted: true,
		EvidenceBasis:   policy.BasisDirectVerification,
		ProviderClasses: []verification.ProviderClass{verification.ClassStandIn},
	}
	for _, tc := range []struct {
		name    string
		spoil   func(*policy.PreDisclosureInput)
		outcome policy.Outcome
		rule    policy.Rule
		reason  string
		gate    gates.ID
	}{
		{name: "accepted", outcome: policy.OutcomeAccept, rule: policy.RuleTransferOtherwise},
		{
			name:    "the registry no longer lets the issuer issue",
			spoil:   func(in *policy.PreDisclosureInput) { in.Trusted = false },
			outcome: policy.OutcomeReject, rule: policy.RuleTransferGateFailed,
			reason: gates.ReasonIssuerNotAccepted, gate: gates.IssuerTrust,
		},
		{
			name: "an issuer this policy does not accept for this purpose",
			spoil: func(in *policy.PreDisclosureInput) {
				in.Purpose, in.Issuer = "LOAN_ORIGINATION", uuid.Must(uuid.NewV7())
			},
			outcome: policy.OutcomeReject, rule: policy.RuleTransferGateFailed,
			reason: gates.ReasonIssuerNotAccepted, gate: gates.IssuerTrust,
		},
		{
			name:    "a credential that itself rests on reliance",
			spoil:   func(in *policy.PreDisclosureInput) { in.EvidenceBasis = policy.BasisReliance },
			outcome: policy.OutcomeReject, rule: policy.RuleTransferGateFailed,
			reason: gates.ReasonRelianceBasisNotAccepted, gate: gates.RelianceBasis,
		},
		{
			name: "evidence from a provider class this policy refuses",
			spoil: func(in *policy.PreDisclosureInput) {
				in.ProviderClasses = []verification.ProviderClass{verification.ProviderClass("SOMETHING_ELSE")}
			},
			outcome: policy.OutcomeReject, rule: policy.RuleProvenanceRefused,
			reason: gates.ReasonProvenanceNotAccepted, gate: gates.Provenance,
		},
		{
			name:    "a credential that says nothing about what produced its evidence",
			spoil:   func(in *policy.PreDisclosureInput) { in.ProviderClasses = nil },
			outcome: policy.OutcomeReject, rule: policy.RuleProvenanceRefused,
			reason: gates.ReasonProvenanceNotAccepted, gate: gates.Provenance,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := good
			if tc.spoil != nil {
				tc.spoil(&in)
			}
			d := p.PreDisclose(in)
			if d.Outcome != tc.outcome || d.Rule != tc.rule {
				t.Fatalf("%s by %s, want %s by %s", d.Outcome, d.Rule, tc.outcome, tc.rule)
			}
			if d.Type != policy.TypePreDisclosure || d.Basis != policy.BasisAutomated ||
				d.PolicyVersion != p.Version() || d.PolicyDigest != p.Digest() {
				t.Fatalf("the decision does not name what produced it: %+v", d)
			}
			if len(d.GateResults) != 3 {
				t.Fatalf("gate results %v", d.GateResults)
			}
			if tc.reason == "" {
				if len(d.ReasonCodes) != 0 {
					t.Fatalf("an acceptance with reasons %v", d.ReasonCodes)
				}
				return
			}
			if len(d.ReasonCodes) == 0 || d.ReasonCodes[0] != tc.reason {
				t.Fatalf("reasons %v, want %s", d.ReasonCodes, tc.reason)
			}
			if d.GateResults[tc.gate] == verification.ResultPass {
				t.Fatalf("%s passed on a refusal: %v", tc.gate, d.GateResults)
			}
		})
	}
}

// An institution that has configured no relying section accepts nothing: the
// gates are UNKNOWN, because nothing was evaluated, and the outcome is REJECT.
func TestWithoutARelyingSectionNothingIsAccepted(t *testing.T) {
	raw := string(devPolicyBytes(t))
	p, err := policy.Parse([]byte(raw[:strings.Index(raw, "# What this institution accepts")]), "dev")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	d := p.PreDisclose(policy.PreDisclosureInput{Purpose: "ACCOUNT_OPENING", Issuer: accepted, Trusted: true,
		EvidenceBasis: policy.BasisDirectVerification})
	if d.Outcome != policy.OutcomeReject || len(d.ReasonCodes) != 1 || d.ReasonCodes[0] != policy.ReasonNoRelyingPolicy {
		t.Fatalf("the decision: %+v", d)
	}
	for _, g := range d.GateResults {
		if g != verification.ResultUnknown {
			t.Fatalf("gate results %v", d.GateResults)
		}
	}
}
