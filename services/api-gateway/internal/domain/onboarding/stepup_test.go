package onboarding_test

import (
	"fmt"
	"strings"
	"testing"

	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// stepUpPolicy asks the customer for more rather than queueing a human,
// whatever the evidence was unclear about. Kept for the end-to-end test that
// is not yet passing: SubmitStepUp reaches SCORING, and the re-score does not
// then produce a new score, so the session does not settle.
func (e *env) stepUpPolicy(t *testing.T, version string) *policy.Policy {
	t.Helper()
	raw := strings.Replace(fmt.Sprintf(policyTemplate, version, e.instID, "REJECTED"),
		"default: MANUAL_REVIEW", "default: STEP_UP_REQUIRED", 1)
	p, err := policy.Parse([]byte(raw), "dev")
	must(t, err)
	return p
}

// A session nobody comes back to does not sit in step-up for ever.
func TestAStepUpExpiresWithItsSession(t *testing.T) {
	if _, err := verification.Machine.Find(verification.StateStepUpRequired, verification.TriggerExpire); err != nil {
		t.Fatalf("a session waiting for a customer cannot expire: %v", err)
	}
}
