package transfer

import (
	"fmt"
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The design tables, restated by hand so the test fails when code and design
// disagree (10 §30.14, §30.16, §30.17, §30.21).
var wantTransfer = func() map[string]State {
	m := map[string]State{
		"—/request_transfer":                             StateRequested,
		"REQUESTED/engage_holder":                        StateHolderEngaged,
		"HOLDER_ENGAGED/select_credential":               StateCredentialSelected,
		"CREDENTIAL_SELECTED/signature_verified":         StateIssuerSignatureVerified,
		"CREDENTIAL_SELECTED/signature_invalid":          StateCredentialSignatureInvalid,
		"CREDENTIAL_SELECTED/credential_invalid":         StateCredentialInvalid,
		"ISSUER_SIGNATURE_VERIFIED/credential_invalid":   StateCredentialInvalid,
		"PRE_DISCLOSURE_ACCEPTED/credential_invalid":     StateCredentialInvalid,
		"CREDENTIAL_SELECTED/inconclusive":               StateInconclusive,
		"ISSUER_SIGNATURE_VERIFIED/inconclusive":         StateInconclusive,
		"HOLDER_VERIFICATION_PENDING/inconclusive":       StateInconclusive,
		"ISSUER_SIGNATURE_VERIFIED/credential_validated": StateCredentialValidated,
		"ISSUER_SIGNATURE_VERIFIED/credential_revoked":   StateCredentialRevoked,
		"PRE_DISCLOSURE_ACCEPTED/credential_revoked":     StateCredentialRevoked,
		"ISSUER_SIGNATURE_VERIFIED/credential_expired":   StateCredentialExpired,
		"PRE_DISCLOSURE_ACCEPTED/credential_expired":     StateCredentialExpired,
		"CREDENTIAL_VALIDATED/capture_consent":           StateConsentCaptured,
		"CREDENTIAL_VALIDATED/deny_consent":              StateConsentDenied,
		"CONSENT_CAPTURED/issue_challenge":               StateHolderVerificationPending,
		"HOLDER_VERIFICATION_PENDING/record_unknown":     StateHolderVerificationPending,
		"HOLDER_VERIFICATION_PENDING/reissue_challenge":  StateHolderVerificationPending,
		"HOLDER_VERIFICATION_PENDING/holder_verified":    StateHolderVerified,
		"HOLDER_VERIFICATION_PENDING/liveness_failed":    StateLivenessFailed,
		"HOLDER_VERIFICATION_PENDING/holder_mismatch":    StateHolderMismatch,
		"HOLDER_VERIFIED/accept_pre_disclosure":          StatePreDisclosureAccepted,
		"HOLDER_VERIFIED/reject_pre_disclosure":          StatePolicyRejected,
		"HOLDER_VERIFIED/revoke_consent":                 StateConsentRevoked,
		"PRE_DISCLOSURE_ACCEPTED/revoke_consent":         StateConsentRevoked,
		"PRE_DISCLOSURE_ACCEPTED/authorize":              StateAuthorized,
		"AUTHORIZED/delivery_available":                  StateDeliveryPending,
		"AUTHORIZED/revoke_authorization":                StateAuthorizationRevoked,
		"DELIVERY_PENDING/revoke_authorization":          StateAuthorizationRevoked,
		"DELIVERY_PENDING/deliver":                       StateDelivered,
		"DELIVERY_PENDING/expire_delivery":               StateDeliveryExpired,
	}
	// Every state before AUTHORIZED may be cancelled, or expire.
	for _, s := range []State{StateRequested, StateHolderEngaged, StateCredentialSelected, StateIssuerSignatureVerified,
		StateCredentialValidated, StateConsentCaptured, StateHolderVerificationPending, StateHolderVerified, StatePreDisclosureAccepted} {
		m[string(s)+"/cancel_transfer"] = StateCancelled
		m[string(s)+"/expire_transfer"] = StateExpired
	}
	return m
}()

var wantToken = map[string]TokenState{
	"—/issue_token":       TokenIssued,
	"ISSUED/redeem_token": TokenRedeemed,
	"ISSUED/expire_token": TokenExpired,
	"ISSUED/revoke_token": TokenRevoked,
}

var wantAuthorization = map[string]AuthorizationState{
	"—/issue_authorization":           AuthorizationIssued,
	"ISSUED/exercise_authorization":   AuthorizationExercised,
	"ISSUED/expire_authorization":     AuthorizationExpired,
	"ISSUED/invalidate_authorization": AuthorizationInvalidated,
}

var wantDelivery = map[string]DeliveryState{
	"—/make_available":                 DeliveryAvailable,
	"AVAILABLE/materialize":            DeliveryMaterialized,
	"AVAILABLE/expire_delivery_record": DeliveryExpired,
	"AVAILABLE/revoke_delivery":        DeliveryRevoked,
}

func legal[S ~string](m *fsm.Machine[S]) map[string]S {
	out := map[string]S{}
	for _, tr := range m.Transitions() {
		if tr.IsCreation() {
			out["—/"+string(tr.Trigger)] = tr.To
			continue
		}
		for _, from := range tr.From {
			out[fmt.Sprintf("%s/%s", from, tr.Trigger)] = tr.To
		}
	}
	return out
}

func triggers[S ~string](m *fsm.Machine[S]) []fsm.Trigger {
	seen := map[fsm.Trigger]bool{}
	var out []fsm.Trigger
	for _, tr := range m.Transitions() {
		if !seen[tr.Trigger] {
			seen[tr.Trigger] = true
			out = append(out, tr.Trigger)
		}
	}
	return out
}

// matches checks the machine is exactly the design, and that every other
// (state, trigger) pair is refused.
func matches[S ~string](t *testing.T, name string, m *fsm.Machine[S], want map[string]S, illegal int) {
	t.Helper()
	got := legal(m)
	for k, to := range want {
		if got[k] != to {
			t.Errorf("%s: %s leads to %q, want %q", name, k, got[k], to)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s: machine declares %s, which the design does not", name, k)
		}
	}
	var checked int
	for _, s := range m.States() {
		for _, tr := range triggers(m) {
			if _, ok := got[fmt.Sprintf("%s/%s", s, tr)]; ok {
				continue
			}
			checked++
			if _, err := m.Find(s, tr); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
				t.Errorf("%s: Find(%s, %s) = %v, want ILLEGAL_TRANSITION", name, s, tr, err)
			}
		}
	}
	if checked != illegal {
		t.Errorf("%s: checked %d illegal pairs, want %d", name, checked, illegal)
	}
}

func TestTheTransferMachineIsTheDesign(t *testing.T) {
	// 26 states × 28 triggers, of which 51 are legal from a state.
	matches(t, "credential_transfer", Machine, wantTransfer, 677)
	for _, s := range []State{StateDelivered, StateConsentDenied, StateCancelled, StateExpired, StateCredentialSignatureInvalid,
		StateCredentialInvalid, StateCredentialRevoked, StateCredentialExpired, StateInconclusive, StateLivenessFailed,
		StateHolderMismatch, StatePolicyRejected, StateConsentRevoked, StateAuthorizationRevoked, StateDeliveryExpired} {
		if !Machine.IsTerminal(s) {
			t.Errorf("%s should be terminal", s)
		}
	}
}

func TestTheTokenAuthorizationAndDeliveryMachinesAreTheDesign(t *testing.T) {
	// 4 states × 4 triggers, of which 3 are legal from a state.
	for name, m := range map[string]*fsm.Machine[TokenState]{
		"request_code": RequestCodeMachine, "share_code": ShareCodeMachine, "capture_challenge": ChallengeMachine,
	} {
		matches(t, name, m, wantToken, 13)
	}
	matches(t, "authorization", AuthorizationMachine, wantAuthorization, 13)
	matches(t, "delivery", DeliveryMachine, wantDelivery, 13)
}

// Who may do what (§30.14): nothing after selection is the holder's or the
// relier's to decide but consent, the challenge, and cancellation before
// authorization; the relier can do nothing but ask and cancel.
func TestOnlyTheRightActorsMoveATransfer(t *testing.T) {
	allowed := func(trig fsm.Trigger, actor fsm.ActorKind) bool {
		for _, tr := range Machine.Transitions() {
			if tr.Trigger == trig && fsm.CheckActor(tr, actor) == nil {
				return true
			}
		}
		return false
	}
	holderMay := map[fsm.Trigger]bool{TriggerEngage: true, TriggerSelect: true, TriggerCaptureConsent: true, TriggerDenyConsent: true,
		TriggerIssueChallenge: true, TriggerReissueChallenge: true, TriggerRevokeConsent: true, TriggerCancel: true}
	relierMay := map[fsm.Trigger]bool{TriggerRequest: true, TriggerCancel: true}
	// The service may also revoke consent, when a re-check finds it gone
	// (§15.7); everything else the holder may do is theirs alone.
	for _, trig := range triggers(Machine) {
		if got := allowed(trig, fsm.ActorHolder); got != holderMay[trig] {
			t.Errorf("holder may %s: %v, want %v", trig, got, holderMay[trig])
		}
		if got := allowed(trig, fsm.ActorRelier); got != relierMay[trig] {
			t.Errorf("relier may %s: %v, want %v", trig, got, relierMay[trig])
		}
		if allowed(trig, fsm.ActorIssuer) {
			t.Errorf("an issuer may %s a transfer", trig)
		}
	}
	// An issuer issues and revokes its share codes, and never redeems one.
	for _, tr := range ShareCodeMachine.Transitions() {
		if tr.Trigger == TriggerRedeemToken && fsm.CheckActor(tr, fsm.ActorIssuer) == nil {
			t.Error("an issuer may redeem a share code")
		}
	}
}
