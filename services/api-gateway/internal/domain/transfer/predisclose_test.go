package transfer_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/transfer"
)

// verified carries a transfer through holder verification, where the relier's
// own policy decides next.
func (w world) verified(t *testing.T, person string) (transfer.Session, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	sess, transferID := w.captured(t, person)
	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	must(t, w.capture(t, sess, challenge, person))
	return sess, transferID
}

func (w world) decision(t *testing.T, transferID uuid.UUID) (outcome, rule string, reasons []string, gateResults string) {
	t.Helper()
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT outcome, rule, reason_codes, gate_results::text FROM decisions
		 WHERE transfer_session_id = $1 AND decision_type = 'PRE_DISCLOSURE'`,
		transferID).Scan(&outcome, &rule, &reasons, &gateResults))
	return outcome, rule, reasons, gateResults
}

// §30.14 row 20 and §28.4: with the holder verified, the relier's own policy
// decides whether to accept this credential at all — on metadata only. The
// decision is recorded with the gates it rests on and the exact policy that
// produced it.
func TestTheReliersPolicyAcceptsBeforeAnythingIsDisclosed(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	_, transferID := w.verified(t, "accepted-"+uuid.NewString()[:8])

	must(t, w.s.Validator.PreDisclose(ctx, transferID))
	if got := w.state(t, transferID); got != "PRE_DISCLOSURE_ACCEPTED" {
		t.Fatalf("after pre-disclosure: %s", got)
	}
	outcome, rule, reasons, gateResults := w.decision(t, transferID)
	if outcome != "ACCEPT" || rule != "R3_OTHERWISE" || len(reasons) != 0 {
		t.Fatalf("the decision: %s %s %v", outcome, rule, reasons)
	}
	// The transfer names the decision it rests on, as it names its evidence.
	var decisionID, recorded uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT t.pre_disclosure_decision_id, d.decision_id FROM credential_transfer_sessions t
		  JOIN decisions d ON d.transfer_session_id = t.transfer_session_id
		 WHERE t.transfer_session_id = $1`, transferID).Scan(&decisionID, &recorded))
	if decisionID != recorded {
		t.Fatalf("the transfer names decision %s, the decision is %s", decisionID, recorded)
	}
	for _, gate := range []gates.ID{gates.IssuerTrust, gates.RelianceBasis, gates.Provenance} {
		if !strings.Contains(gateResults, `"`+string(gate)+`": "PASS"`) {
			t.Errorf("gate results %s do not pass %s", gateResults, gate)
		}
	}
	// The decision is the platform's record, taken for the relier: a relier's
	// own chain never holds a transfer.
	var tenants []uuid.UUID
	rows, err := w.s.Pool.Query(ctx, `SELECT DISTINCT tenant_id FROM decisions WHERE transfer_session_id = $1`, transferID)
	must(t, err)
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		must(t, rows.Scan(&id))
		tenants = append(tenants, id)
	}
	must(t, rows.Err())
	if len(tenants) != 1 || tenants[0] != w.s.Platform {
		t.Fatalf("the decision lives in tenants %v", tenants)
	}
	// The consent stands: it is used at authorization, not here.
	if state, _, _, _ := w.consentState(t, transferID); state != string(consent.StateGranted) {
		t.Fatalf("the consent after acceptance: %s", state)
	}
}

// §28.4 rows 1 and 2: what a relier refuses, and why. A rejection ends the
// transfer, revokes the consent, and tells the relier its own reasons — they
// are its own policy's, and reveal nothing about the credential.
// T-TR-07 (F31): the relier's own policy refuses, with its own reason codes.
func TestTheReliersPolicyRefusesWithItsOwnReasons(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		relying string
		rule    string
		reason  string
	}{
		{
			name: "an issuer it does not accept",
			relying: `relying:
  accepted_issuers:
    ACCOUNT_OPENING: []
  allowed_provider_classes: [STAND_IN, UNVALIDATED_MODEL, VALIDATED]
  accept_reliance_basis: false
  max_status_age_minutes: 15
`,
			rule: "R1_TRANSFER_GATE_FAILED", reason: gates.ReasonIssuerNotAccepted,
		},
		{
			name: "a purpose it has not configured at all",
			relying: `relying:
  accepted_issuers:
    LOAN_ORIGINATION: ["*"]
  allowed_provider_classes: [STAND_IN, UNVALIDATED_MODEL, VALIDATED]
  accept_reliance_basis: false
  max_status_age_minutes: 15
`,
			rule: "R1_TRANSFER_GATE_FAILED", reason: gates.ReasonIssuerNotAccepted,
		},
		{
			name: "evidence of a kind it does not accept",
			relying: `relying:
  accepted_issuers:
    ACCOUNT_OPENING: ["*"]
  allowed_provider_classes: [VALIDATED]
  accept_reliance_basis: false
  max_status_age_minutes: 15
`,
			rule: "R2_PROVENANCE_NOT_ACCEPTED", reason: gates.ReasonProvenanceNotAccepted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.s.Relying(t, w.relier, "policy-v1.0.1", tc.relying)
			_, transferID := w.verified(t, "refused-"+uuid.NewString()[:8])

			must(t, w.s.Validator.PreDisclose(ctx, transferID))
			var reason string
			must(t, w.s.Pool.QueryRow(ctx, `
				SELECT state || ' ' || coalesce(terminal_reason_code, '') FROM credential_transfer_sessions
				 WHERE transfer_session_id = $1`, transferID).Scan(&reason))
			if reason != "POLICY_REJECTED "+transfer.ReasonPolicyRejected {
				t.Fatalf("after the refusal: %s", reason)
			}
			outcome, rule, reasons, _ := w.decision(t, transferID)
			if outcome != "REJECT" || rule != tc.rule || len(reasons) == 0 || reasons[0] != tc.reason {
				t.Fatalf("the decision: %s %s %v", outcome, rule, reasons)
			}
			// The relier is told its own reasons, and the holder's consent is
			// taken back with the transfer.
			view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
			must(t, err)
			if view.Status != transfer.RelierPolicyRejected || len(view.ReasonCodes) == 0 || view.ReasonCodes[0] != tc.reason {
				t.Fatalf("the relier's view: %+v", view)
			}
			if state, _, _, _ := w.consentState(t, transferID); state != string(consent.StateRevoked) {
				t.Fatalf("the consent after a refusal: %s", state)
			}
		})
	}
}

// An institution that has not said what it relies on relies on nothing: no
// relying section is a rejection, never a default acceptance.
func TestAnInstitutionWithNoRelyingPolicyAcceptsNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.s.Relying(t, w.relier, "policy-v1.0.2", "")
	_, transferID := w.verified(t, "unconfigured-"+uuid.NewString()[:8])

	must(t, w.s.Validator.PreDisclose(ctx, transferID))
	if got := w.state(t, transferID); got != "POLICY_REJECTED" {
		t.Fatalf("with no relying policy: %s", got)
	}
	_, _, reasons, gateResults := w.decision(t, transferID)
	if len(reasons) != 1 || reasons[0] != transfer.ReasonNoPolicy || !strings.Contains(gateResults, `"UNKNOWN"`) {
		t.Fatalf("the decision: %v, gates %s", reasons, gateResults)
	}
}
