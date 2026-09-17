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
	if _, err := p.Context(gates.SessionReuse, "CLAIMS"); err == nil {
		t.Fatal("a reuse context was returned from a policy that configures none")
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

// T-PO-04: the schema and the semantic checks refuse every malformed policy.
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
		{"Phase 1B section", []edit{{"environment: dev\n", "environment: dev\nrelying:\n  accepted_issuers: []\n"}}, "dev", "relying"},
		{"unknown context key", []edit{{"  initial:\n", "  reuse_claims: {}\n  initial:\n"}}, "dev", "reuse_claims"},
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
