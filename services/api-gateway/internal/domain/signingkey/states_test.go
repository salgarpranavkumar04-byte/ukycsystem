package signingkey

import (
	"fmt"
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// wantTransitions restates docs/phase-1/10-state-machines.md §30.2 by hand, so
// the test fails when the code and the design disagree.
var wantTransitions = map[string]State{
	"—/register":            StateRegistered,
	"REGISTERED/activate":   StateActive,
	"REGISTERED/reject":     StateRejected,
	"ACTIVE/begin_retiring": StateRetiring,
	"RETIRING/retire":       StateRetired,
	"ACTIVE/revoke":         StateRevoked,
	"RETIRING/revoke":       StateRevoked,
	"RETIRED/revoke":        StateRevoked,
}

var wantKinds = map[State]fsm.StateKind{
	StateRegistered: fsm.KindInitial,
	StateActive:     fsm.KindIntermediate,
	StateRetiring:   fsm.KindIntermediate,
	StateRetired:    fsm.KindIntermediate,
	StateRejected:   fsm.KindTerminal,
	StateRevoked:    fsm.KindTerminal,
}

func legalKeys() map[string]State {
	got := map[string]State{}
	for _, tr := range Machine.Transitions() {
		if tr.IsCreation() {
			got["—/"+string(tr.Trigger)] = tr.To
			continue
		}
		for _, from := range tr.From {
			got[fmt.Sprintf("%s/%s", from, tr.Trigger)] = tr.To
		}
	}
	return got
}

func TestTheMachineIsTheDesign(t *testing.T) {
	for state, kind := range wantKinds {
		got, ok := Machine.Kind(state)
		if !ok || got != kind {
			t.Errorf("state %s: kind %v (known %v), want %v", state, got, ok, kind)
		}
	}
	if n := len(Machine.States()); n != len(wantKinds) {
		t.Errorf("%d states, want %d", n, len(wantKinds))
	}
	got := legalKeys()
	for key, to := range wantTransitions {
		if got[key] != to {
			t.Errorf("transition %s leads to %q, want %q", key, got[key], to)
		}
	}
	for key := range got {
		if _, ok := wantTransitions[key]; !ok {
			t.Errorf("machine declares %s, which the design does not", key)
		}
	}
}

func TestEveryIllegalTransitionIsRejected(t *testing.T) {
	legal := legalKeys()
	triggers := []fsm.Trigger{TriggerRegister, TriggerActivate, TriggerReject, TriggerBeginRetiring, TriggerRetire, TriggerRevoke}
	var checked int
	for _, state := range Machine.States() {
		for _, trigger := range triggers {
			if _, ok := legal[fmt.Sprintf("%s/%s", state, trigger)]; ok {
				continue
			}
			checked++
			if _, err := Machine.Find(state, trigger); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
				t.Errorf("Find(%s, %s) = %v, want ILLEGAL_TRANSITION", state, trigger, err)
			}
		}
	}
	// 6 states × 6 triggers, of which 7 are legal from a state.
	if checked != 29 {
		t.Errorf("checked %d illegal pairs, want 29", checked)
	}
}

// A key is retired only by its successor's activation: nobody but the trust
// service moves an ACTIVE key to RETIRING, and nobody but governance activates.
func TestWhoMayMoveAKey(t *testing.T) {
	for _, tc := range []struct {
		from    State
		trigger fsm.Trigger
		allowed []fsm.ActorKind
		refused []fsm.ActorKind
	}{
		{StateRegistered, TriggerActivate, []fsm.ActorKind{fsm.ActorGovernance}, []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorService}},
		{StateActive, TriggerBeginRetiring, []fsm.ActorKind{fsm.ActorService}, []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorGovernance}},
		{StateActive, TriggerRevoke, []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorGovernance}, []fsm.ActorKind{fsm.ActorService}},
	} {
		tr, err := Machine.Find(tc.from, tc.trigger)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range tc.allowed {
			if err := fsm.CheckActor(tr, a); err != nil {
				t.Errorf("%s may not %s from %s: %v", a, tc.trigger, tc.from, err)
			}
		}
		for _, a := range tc.refused {
			if err := fsm.CheckActor(tr, a); err == nil {
				t.Errorf("%s may %s from %s", a, tc.trigger, tc.from)
			}
		}
	}
}
