package transfer

import "testing"

// T-TR-20 (the projection's half; the API's is batch 9): before the holder is
// verified the relier sees IN_PROGRESS or NOT_COMPLETED, and a credential that
// failed looks exactly like a holder who stopped. After verification it sees
// the §15.6 names.
func TestTheRelierSeesNoStatusBeforeVerification(t *testing.T) {
	preVerification := []State{StateRequested, StateHolderEngaged, StateCredentialSelected, StateIssuerSignatureVerified,
		StateCredentialValidated, StateConsentCaptured, StateHolderVerificationPending,
		StateConsentDenied, StateCancelled, StateExpired, StateCredentialSignatureInvalid, StateCredentialInvalid,
		StateCredentialRevoked, StateCredentialExpired, StateInconclusive, StateLivenessFailed, StateHolderMismatch}
	for _, s := range preVerification {
		for _, holderStage := range []bool{false, true} {
			status, coarse := relierStatus(s, false, holderStage)
			switch {
			case status == RelierInProgress && coarse == "":
			case status == RelierNotCompleted && (coarse == CoarseHolderIncomplete || coarse == CoarseVerificationFailed):
			default:
				t.Errorf("%s (holder stage %v): the relier sees %s/%s", s, holderStage, status, coarse)
			}
		}
	}
	// A credential's failure is indistinguishable from the holder not finishing.
	denied, _ := relierStatus(StateConsentDenied, false, false)
	_, deniedCoarse := relierStatus(StateConsentDenied, false, false)
	for _, s := range []State{StateCredentialSignatureInvalid, StateCredentialInvalid, StateCredentialRevoked,
		StateCredentialExpired, StateCancelled, StateExpired} {
		if status, coarse := relierStatus(s, false, false); status != denied || coarse != deniedCoarse {
			t.Errorf("%s reads %s/%s, not like a holder who declined", s, status, coarse)
		}
	}
	if _, c := relierStatus(StateInconclusive, false, false); c != CoarseHolderIncomplete {
		t.Errorf("trust data stale before holder verification reads %s", c)
	}
	if _, c := relierStatus(StateInconclusive, false, true); c != CoarseVerificationFailed {
		t.Errorf("holder verification inconclusive reads %s", c)
	}

	for s, want := range map[State]string{
		StateHolderVerified: RelierHolderVerified, StatePreDisclosureAccepted: RelierHolderVerified,
		StatePolicyRejected: RelierPolicyRejected, StateAuthorized: RelierAuthorized, StateDeliveryPending: RelierAuthorized,
		StateDelivered: RelierDelivered, StateConsentRevoked: "CONSENT_REVOKED", StateAuthorizationRevoked: "AUTHORIZATION_REVOKED",
		StateDeliveryExpired: "DELIVERY_EXPIRED", StateCancelled: "CANCELLED", StateExpired: "EXPIRED",
	} {
		if status, _ := relierStatus(s, true, true); status != want {
			t.Errorf("after verification, %s reads %s, want %s", s, status, want)
		}
	}
	for _, s := range Machine.States() {
		if status, _ := relierStatus(s, false, false); status == string(StateCredentialRevoked) || status == string(StateCredentialExpired) {
			t.Errorf("%s leaks a credential status", s)
		}
	}
}
