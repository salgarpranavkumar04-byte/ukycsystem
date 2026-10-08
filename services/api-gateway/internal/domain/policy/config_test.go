package policy_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/verification"
)

func devPolicyBytes(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/policy-dev.yaml")
	if err != nil {
		t.Fatalf("read policy fixture: %v", err)
	}
	return raw
}

func devPolicy(t testing.TB) *policy.Policy {
	t.Helper()
	p, err := policy.Parse(devPolicyBytes(t), "dev")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func TestTheDevPolicyLoadsWithItsDigest(t *testing.T) {
	raw := devPolicyBytes(t)
	p := devPolicy(t)

	if p.Version() != "policy-v1.0.0" {
		t.Fatalf("version %q", p.Version())
	}
	if want := fmt.Sprintf("sha256:%x", sha256.Sum256(raw)); p.Digest() != want {
		t.Fatalf("digest %s, want %s", p.Digest(), want)
	}
	ctx, err := p.Context(gates.SessionFull, "INITIAL")
	if err != nil {
		t.Fatalf("Context: %v", err)
	}
	if ctx.AttemptCap(verification.EvidenceLiveness) != 5 || ctx.AttemptCap(verification.EvidenceDocumentExpiry) != 3 {
		t.Fatalf("attempt caps: liveness %d, expiry %d", ctx.AttemptCap(verification.EvidenceLiveness), ctx.AttemptCap(verification.EvidenceDocumentExpiry))
	}
	if ctx.ReviewSLA != 72*time.Hour || !ctx.FourEyes || ctx.ModelVersion != "score-stub-v0" {
		t.Fatalf("review SLA %s, four eyes %v, model %s", ctx.ReviewSLA, ctx.FourEyes, ctx.ModelVersion)
	}
	catalogue, _ := gates.Catalogue(gates.SessionFull)
	if !slices.Equal(ctx.Gates, catalogue) {
		t.Fatalf("gates %v", ctx.Gates)
	}
	reuse, err := p.Context(gates.SessionReuse, "CLAIMS")
	if err != nil {
		t.Fatalf("Context(reuse): %v", err)
	}
	reuseCatalogue, _ := gates.Catalogue(gates.SessionReuse)
	if !slices.Equal(reuse.Gates, reuseCatalogue) {
		t.Fatalf("reuse gates %v", reuse.Gates)
	}
	if !slices.Contains(reuse.RequiredChecks, verification.EvidenceCredentialReuse) {
		t.Fatalf("reuse required checks %v", reuse.RequiredChecks)
	}
	purposes, ok := p.ReusePurposes()
	if !ok || !slices.Equal(purposes, []string{"ACCOUNT_OPENING", "LOAN_ORIGINATION"}) {
		t.Fatalf("reuse purposes %v (%v)", purposes, ok)
	}

	// Any byte changes the digest: a decision names the exact file it ran under.
	edited, err := policy.Parse(append(raw, []byte("# reviewed\n")...), "dev")
	if err != nil {
		t.Fatalf("Parse edited: %v", err)
	}
	if edited.Digest() == p.Digest() {
		t.Fatal("an edited file kept its digest")
	}
}

// The issuance section: what a VERIFIED onboarding issues. A policy without
// one issues nothing.
func TestTheIssuanceSectionLoads(t *testing.T) {
	p := devPolicy(t)
	iss, ok := p.Issuance()
	if !ok || !iss.IssueCredential || iss.RequireHolderBinding || iss.MaxCredentialAge != 365*24*time.Hour {
		t.Fatalf("issuance %+v, %v", iss, ok)
	}
	if want := []string{"address", "date_of_birth", "legal_name", "nationality", "subject_token"}; !slices.Equal(iss.PortableClaims, want) {
		t.Fatalf("portable claims %v, want %v", iss.PortableClaims, want)
	}
	iss.PortableClaims[0] = "changed"
	if again, _ := p.Issuance(); again.PortableClaims[0] != "address" {
		t.Fatal("a caller changed the policy's portable claims")
	}
	raw := string(devPolicyBytes(t))
	without, err := policy.Parse([]byte(raw[:strings.Index(raw, "# What a VERIFIED onboarding issues")]), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := without.Issuance(); ok {
		t.Fatal("a policy with no issuance section issues")
	}
}

// T-PO-04: the schema and the semantic checks refuse every malformed policy.
// Reuse is opt-in: an institution that has not said what it will onboard by
// reuse for cannot onboard by reuse, and the intake refuses rather than
// guessing (§8.5).
func TestAPolicyWithoutAReuseSectionOnboardsNoReuse(t *testing.T) {
	raw := string(devPolicyBytes(t))
	start := strings.Index(raw, "reuse_onboarding:")
	end := strings.Index(raw, "# What a VERIFIED onboarding issues")
	if start < 0 || end < 0 || end < start {
		t.Fatal("the fixture no longer has a reuse section to remove")
	}
	p, err := policy.Parse([]byte(raw[:start]+raw[end:]), "dev")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if _, err := p.Context(gates.SessionReuse, "CLAIMS"); err == nil {
		t.Fatal("a reuse context was returned from a policy that configures none")
	}
	if purposes, ok := p.ReusePurposes(); ok {
		t.Fatalf("purposes %v were accepted for reuse", purposes)
	}
}

func TestMalformedPoliciesAreRefused(t *testing.T) {
	type edit struct{ old, new string }
	cases := []struct {
		name  string
		edits []edit
		env   string
		want  string
	}{
		{"unknown gate id", []edit{{"HG-DOC-SIG,", "HG-MAGIC,"}}, "dev", "/onboarding/initial/gates/0"},
		{"transfer gate in Phase 1A", []edit{{"HG-FRESH]", "HG-FRESH, HG-HOLDER]"}}, "dev", "/onboarding/initial/gates/8"},
		{"catalogued gate removed", []edit{{", HG-FRESH]", "]"}}, "dev", "cannot be removed"},
		{"gate not evaluated for the session type", []edit{{"HG-FRESH]", "HG-FRESH, HG-REUSE-INTAKE]"}}, "dev", "not evaluated"},
		{"non-finite SLA", []edit{{"sla_hours: 72", "sla_hours: .inf"}}, "dev", "non-finite"},
		{"NaN attempt cap", []edit{{"default: 3", "default: .nan"}}, "dev", "non-finite"},
		{"fractional SLA", []edit{{"sla_hours: 72", "sla_hours: 72.5"}}, "dev", "sla_hours"},
		{"attempt cap of zero", []edit{{"default: 3", "default: 0"}}, "dev", "attempt_caps"},
		{"attempt cap too high", []edit{{"LIVENESS: 5", "LIVENESS: 11"}}, "dev", "attempt_caps"},
		{"attempt cap for a check not run", []edit{{"LIVENESS: 5", "LIVENESS: 5\n      BIOMETRIC_AUTH: 2"}}, "dev", "does not run"},
		{"insufficient evidence verifies", []edit{{"LOW_QUALITY: REJECTED", "LOW_QUALITY: VERIFIED"}}, "dev", "LOW_QUALITY"},
		{"insufficient evidence without a default", []edit{{"      default: MANUAL_REVIEW\n", ""}}, "dev", "default"},
		{"rule that verifies", []edit{{"sanctions_hit: MANUAL_REVIEW", "sanctions_hit: VERIFIED"}}, "dev", "sanctions_hit"},
		{"unknown rule", []edit{{"sanctions_hit: MANUAL_REVIEW", "credit_score_low: REJECTED"}}, "dev", "credit_score_low"},
		{"rule over a check not run", []edit{{"optional_checks: [DUPLICATE_CHECK, SANCTIONS_SCREENING]", "optional_checks: [DUPLICATE_CHECK]"}}, "dev", "does not run"},
		{"score used for decisions", []edit{{"use_score: false", "use_score: true"}}, "dev", "use_score"},
		{"unknown check type", []edit{{"LIVENESS, IDENTITY_MATCH]", "LIVENESS, IDENTITY_MATCH, CREDIT_BUREAU]"}}, "dev", "/onboarding/initial/required_checks/5"},
		{"gate-backed check not required", []edit{{"DOCUMENT_EXPIRY, LIVENESS, IDENTITY_MATCH]", "DOCUMENT_EXPIRY, IDENTITY_MATCH]"}}, "dev", "must be required"},
		{"check both required and optional", []edit{{"[DUPLICATE_CHECK, SANCTIONS_SCREENING]", "[DUPLICATE_CHECK, SANCTIONS_SCREENING, LIVENESS]"}}, "dev", "both required and optional"},
		{"a relying section missing what it must say", []edit{{"environment: dev\n", "environment: dev\nrelying:\n  accepted_issuers: []\n"}}, "dev", "relying"},
		{"a purpose that is not a purpose code", []edit{{"    ACCOUNT_OPENING: [\"*\"]", "    account opening: [\"*\"]"}}, "dev", "relying"},
		{"stand-in evidence accepted outside dev", []edit{
			{"environment: dev", "environment: prod"},
			{", subject_token]", "]"},
		}, "prod", "acceptable in dev only"},
		{"reliance-basis issuance", []edit{{"  require_holder_binding: false\n", "  require_holder_binding: false\n  evidence_basis: RELIANCE\n"}}, "dev", "evidence_basis"},
		{"an unknown portable claim", []edit{{"portable_claims: [legal_name,", "portable_claims: [credit_score, legal_name,"}}, "dev", "portable_claims"},
		{"no portable claims", []edit{{"portable_claims: [legal_name, date_of_birth, address, nationality, subject_token]", "portable_claims: []"}}, "dev", "portable_claims"},
		{"a credential with no lifetime", []edit{{"max_credential_age_days: 365", "max_credential_age_days: 0"}}, "dev", "max_credential_age_days"},
		{"a credential outliving two years", []edit{{"max_credential_age_days: 365", "max_credential_age_days: 731"}}, "dev", "max_credential_age_days"},
		{"holder binding left unsaid", []edit{{"  require_holder_binding: false\n", ""}}, "dev", "require_holder_binding"},
		{"a stand-in subject outside dev", []edit{{"environment: dev", "environment: prod"}}, "prod", "subject_token"},
		{"unknown context key", []edit{{"  initial:\n", "  reuse_claims: {}\n  initial:\n"}}, "dev", "reuse_claims"},
		{"the reuse intake gate removed", []edit{{"gates: [HG-REUSE-INTAKE, HG-PROV, HG-FRESH]", "gates: [HG-PROV, HG-FRESH]"}}, "dev", "cannot be removed"},
		// P2.6: precedence and weights, refused at load.
		{"precedence naming something that is not an outcome", []edit{
			{"  manual_review:", "  precedence: [REJECTED, MANUAL_REVIEW, ESCALATED]\n  manual_review:"}}, "dev", "precedence"},
		{"precedence ranking an outcome twice", []edit{
			{"  manual_review:", "  precedence: [REJECTED, REJECTED, VERIFIED]\n  manual_review:"}}, "dev", "precedence"},
		{"precedence that ranks only some outcomes", []edit{
			{"  manual_review:", "  precedence: [REJECTED, MANUAL_REVIEW]\n  manual_review:"}}, "dev", "precedence"},
		{"a weight on a feature the schema does not have", []edit{
			{"      use_score: false", "      use_score: false\n      weights:\n        credit_score: 1000000"}}, "dev", "credit_score"},
		{"weights that do not sum to one", []edit{
			{"      use_score: false", "      use_score: false\n      weights:\n        document_authenticity: 500000\n        liveness_assurance: 300000"}}, "dev", "sum"},
		{"a negative weight", []edit{
			{"      use_score: false", "      use_score: false\n      weights:\n        document_authenticity: -1"}}, "dev", "weights"},
		{"a fractional weight", []edit{
			{"      use_score: false", "      use_score: false\n      weights:\n        document_authenticity: 0.5"}}, "dev", "weights"},
		{"an onboarding gate in the reuse context", []edit{{"gates: [HG-REUSE-INTAKE, HG-PROV, HG-FRESH]", "gates: [HG-REUSE-INTAKE, HG-LIVE-INIT, HG-PROV, HG-FRESH]"}}, "dev", "not evaluated"},
		{"the reuse intake check not required", []edit{
			{"required_checks: [CREDENTIAL_REUSE]", "required_checks: [SANCTIONS_SCREENING]"},
			{"    optional_checks: [SANCTIONS_SCREENING]\n", ""},
		}, "dev", "must be required"},
		{"a reuse purpose that is not a purpose code", []edit{{"purposes: [ACCOUNT_OPENING, LOAN_ORIGINATION]", "purposes: [\"account opening\"]"}}, "dev", "reuse_onboarding"},
		{"a reuse section with no purposes", []edit{{"purposes: [ACCOUNT_OPENING, LOAN_ORIGINATION]", "purposes: []"}}, "dev", "purposes"},
		{"a reuse section with no purposes at all", []edit{{"  purposes: [ACCOUNT_OPENING, LOAN_ORIGINATION]\n", ""}}, "dev", "purposes"},
		{"an incomplete CDD refresh context", []edit{{"  initial:\n", "  cdd_refresh: {}\n  initial:\n"}}, "dev", "cdd_refresh"},
		{"policy for another environment", nil, "prod", "environment"},
		{"malformed institution id", []edit{{"0192f000-0000-7000-8000-00000000a001", "inst_01HBANKA"}}, "dev", "institution_id"},
		{"malformed version", []edit{{"policy-v1.0.0", "v1"}}, "dev", "policy_version"},
		{"duplicate key", []edit{{"environment: dev\n", "environment: dev\nenvironment: dev\n"}}, "dev", "already defined"},
		{"not YAML", []edit{{"onboarding:", "onboarding: ["}}, "dev", "YAML"},
		{"non-string key", []edit{{"LIVENESS: 5", "5: 5"}}, "dev", "attempt_caps"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := string(devPolicyBytes(t))
			for _, e := range tc.edits {
				if !strings.Contains(raw, e.old) {
					t.Fatalf("fixture no longer contains %q", e.old)
				}
				raw = strings.Replace(raw, e.old, e.new, 1)
			}
			_, err := policy.Parse([]byte(raw), tc.env)
			if err == nil {
				t.Fatal("the policy was accepted")
			}
			if !errors.Is(err, policy.ErrInvalid) {
				t.Fatalf("error is not ErrInvalid: %v", err)
			}
			if strings.Contains(err.Error(), "file://") {
				t.Fatalf("the error leaks a local file path: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error does not mention %q:\n%v", tc.want, err)
			}
		})
	}
}

// The change section says which changes this institution records, and which
// claims each of them may touch (18 §C).
func TestTheChangeSectionLoads(t *testing.T) {
	p := devPolicy(t)
	rules, ok := p.KYCChange()
	if !ok {
		t.Fatal("the dev policy records no changes")
	}
	for _, tc := range []struct {
		name       string
		changeType string
		claims     []string
		allowed    bool
	}{
		{"a listed type and its own claim", "ADDRESS_CHANGE", []string{"address"}, true},
		{"a listed type and both its claims", "NAME_CHANGE", []string{"legal_name", "date_of_birth"}, true},
		{"a claim of another type", "ADDRESS_CHANGE", []string{"legal_name"}, false},
		{"one allowed claim and one not", "NAME_CHANGE", []string{"legal_name", "address"}, false},
		{"a type the policy does not list", "NATIONALITY_CHANGE", []string{"nationality"}, false},
		// A change that names nothing is not a change of everything: it says
		// what was re-verified, and "nothing" is not an answer.
		{"no claim at all", "ADDRESS_CHANGE", nil, false},
	} {
		if got := rules.Allows(tc.changeType, tc.claims); got != tc.allowed {
			t.Errorf("%s: allowed=%v", tc.name, got)
		}
	}
	if rules.RateLimit != 3 || rules.Window != 30*24*time.Hour {
		t.Errorf("rate limit %d per %s", rules.RateLimit, rules.Window)
	}
}
