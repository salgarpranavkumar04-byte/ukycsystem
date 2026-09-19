package consent

import (
	"fmt"
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// §30.15, restated by hand so the test fails when code and design disagree.
var wantConsent = map[string]State{
	"—/grant_consent":                 StateGranted,
	"—/request_consent":               StateRequested,
	"REQUESTED/capture_consent":       StateCaptured,
	"REQUESTED/deny_consent":          StateDenied,
	"CAPTURED/grant_captured_consent": StateGranted,
	"GRANTED/consume_consent":         StateConsumed,
	"CONSUMED/withdraw_consent":       StateWithdrawn,
	"CAPTURED/revoke_consent":         StateRevoked,
	"GRANTED/revoke_consent":          StateRevoked,
	"REQUESTED/expire_consent":        StateExpired,
	"CAPTURED/expire_consent":         StateExpired,
	"GRANTED/expire_consent":          StateExpired,
}

func TestTheConsentMachineIsTheDesign(t *testing.T) {
	got := map[string]State{}
	triggers := map[fsm.Trigger]bool{}
	for _, tr := range Machine.Transitions() {
		triggers[tr.Trigger] = true
		if tr.IsCreation() {
			got["—/"+string(tr.Trigger)] = tr.To
			continue
		}
		for _, from := range tr.From {
			got[fmt.Sprintf("%s/%s", from, tr.Trigger)] = tr.To
		}
	}
	for k, to := range wantConsent {
		if got[k] != to {
			t.Errorf("%s leads to %q, want %q", k, got[k], to)
		}
	}
	for k := range got {
		if _, ok := wantConsent[k]; !ok {
			t.Errorf("the machine declares %s, which the design does not", k)
		}
	}
	var illegal int
	for _, s := range Machine.States() {
		for tr := range triggers {
			if _, ok := got[fmt.Sprintf("%s/%s", s, tr)]; ok {
				continue
			}
			illegal++
			if _, err := Machine.Find(s, tr); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
				t.Errorf("Find(%s, %s) = %v, want ILLEGAL_TRANSITION", s, tr, err)
			}
		}
	}
	// 8 states × 9 triggers, of which 10 are legal from a state.
	if illegal != 62 {
		t.Errorf("checked %d illegal pairs, want 62", illegal)
	}
	// Only the holder confirms, declines or withdraws; only the platform grants a
	// captured consent, and only an institution records an onboarding one.
	for _, tr := range Machine.Transitions() {
		holderMay := tr.Trigger == TriggerCapture || tr.Trigger == TriggerDeny || tr.Trigger == TriggerWithdraw || tr.Trigger == TriggerRevoke
		if got := fsm.CheckActor(tr, fsm.ActorHolder) == nil; got != holderMay {
			t.Errorf("holder may %s: %v, want %v", tr.Trigger, got, holderMay)
		}
		if fsm.CheckActor(tr, fsm.ActorRelier) == nil {
			t.Errorf("a relier may %s a consent", tr.Trigger)
		}
	}
}
