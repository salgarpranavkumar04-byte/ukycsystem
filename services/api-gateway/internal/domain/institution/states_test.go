package institution

import (
	"fmt"
	"sort"
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// wantTransitions restates docs/phase-1/10-state-machines.md §30.1 by hand.
//
// Deriving this from Machine would make the test tautological: it would pass
// for any table, including one that lost a transition. Written out separately,
// it fails when the code and the design document disagree, which is the whole
// point.
var wantTransitions = map[string]State{
	"—/register":                            StateRegistered,
	"REGISTERED/submit_proof_of_possession": StatePendingVerification,
	"PENDING_VERIFICATION/approve":          StateActive,
	"PENDING_VERIFICATION/reject":           StateRejected,
	"ACTIVE/suspend":                        StateSuspended,
	"SUSPENDED/reinstate":                   StateActive,
	"ACTIVE/revoke":                         StateRevoked,
	"SUSPENDED/revoke":                      StateRevoked,
}

var wantKinds = map[State]fsm.StateKind{
	StateRegistered:          fsm.KindInitial,
	StatePendingVerification: fsm.KindIntermediate,
	StateActive:              fsm.KindIntermediate,
	StateSuspended:           fsm.KindIntermediate,
	StateRejected:            fsm.KindTerminal,
	StateRevoked:             fsm.KindTerminal,
}

func TestStateSetMatchesTheDesign(t *testing.T) {
	got := Machine.SortedStates()
	want := []string{"ACTIVE", "PENDING_VERIFICATION", "REGISTERED", "REJECTED", "REVOKED", "SUSPENDED"}

	if len(got) != len(want) {
		t.Fatalf("states = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("states = %v, want %v", got, want)
		}
	}

	for state, kind := range wantKinds {
		gotKind, ok := Machine.Kind(state)
		if !ok {
			t.Errorf("state %q is missing", state)
			continue
		}
		if gotKind != kind {
			t.Errorf("state %q is %s, want %s", state, gotKind, kind)
		}
	}
}

// legalKeys enumerates the (from, trigger) pairs the machine declares.
func legalKeys(t *testing.T) map[string]State {
	t.Helper()

	got := make(map[string]State)
	for _, tr := range Machine.Transitions() {
		if tr.IsCreation() {
			got[fmt.Sprintf("—/%s", tr.Trigger)] = tr.To
			continue
		}
		for _, from := range tr.From {
			got[fmt.Sprintf("%s/%s", from, tr.Trigger)] = tr.To
		}
	}
	return got
}

func TestEveryLegalTransitionSucceeds(t *testing.T) {
	got := legalKeys(t)

	for key, wantTo := range wantTransitions {
		gotTo, ok := got[key]
		if !ok {
			t.Errorf("transition %s is declared in the design but missing from the machine", key)
			continue
		}
		if gotTo != wantTo {
			t.Errorf("transition %s leads to %q, want %q", key, gotTo, wantTo)
		}
	}
	for key := range got {
		if _, ok := wantTransitions[key]; !ok {
			t.Errorf("machine declares transition %s, which the design does not", key)
		}
	}

	// Resolving each one through the real lookup path proves the table is not
	// merely well-formed but actually reachable through Find and Creation.
	for _, tr := range Machine.Transitions() {
		if tr.IsCreation() {
			if _, err := Machine.Creation(tr.Trigger); err != nil {
				t.Errorf("Creation(%q) returned %v", tr.Trigger, err)
			}
			continue
		}
		for _, from := range tr.From {
			resolved, err := Machine.Find(from, tr.Trigger)
			if err != nil {
				t.Errorf("Find(%q, %q) returned %v", from, tr.Trigger, err)
				continue
			}
			if resolved.To != tr.To {
				t.Errorf("Find(%q, %q) leads to %q, want %q", from, tr.Trigger, resolved.To, tr.To)
			}
		}
	}
}

func TestEveryIllegalTransitionIsRejected(t *testing.T) {
	// The full cross-product of states and triggers, minus the legal pairs.
	// Generating it means a transition added to the machine without a matching
	// design entry is caught by the test above, and one removed is caught here.
	legal := legalKeys(t)

	triggers := []fsm.Trigger{
		TriggerRegister, TriggerSubmitProof, TriggerApprove, TriggerReject,
		TriggerSuspend, TriggerReinstate, TriggerRevoke,
	}

	var checked int
	for _, state := range Machine.States() {
		for _, trigger := range triggers {
			key := fmt.Sprintf("%s/%s", state, trigger)
			if _, ok := legal[key]; ok {
				continue
			}
			checked++

			_, err := Machine.Find(state, trigger)
			if err == nil {
				t.Errorf("Find(%q, %q) succeeded, but no such transition is declared", state, trigger)
				continue
			}
			if !fsm.IsCode(err, fsm.CodeIllegalTransition) {
				t.Errorf("Find(%q, %q) returned %v, want ILLEGAL_TRANSITION", state, trigger, err)
			}
		}
	}

	// 6 states x 7 triggers = 42 pairs, of which 7 are legal from a state.
	if want := 35; checked != want {
		t.Errorf("checked %d illegal pairs, want %d", checked, want)
	}
}

func TestTerminalStatesAcceptNothing(t *testing.T) {
	for _, state := range []State{StateRejected, StateRevoked} {
		if !Machine.IsTerminal(state) {
			t.Errorf("%q should be terminal", state)
		}
		if got := Machine.TriggersFrom(state); len(got) != 0 {
			t.Errorf("terminal state %q offers triggers %v", state, got)
		}
	}
}

func TestRevocationIsReachableFromActiveAndSuspended(t *testing.T) {
	// An institution found to be fraudulent must be removable whether or not it
	// was suspended first, so this path is asserted explicitly rather than
	// relying on the generated sweep alone.
	for _, from := range []State{StateActive, StateSuspended} {
		tr, err := Machine.Find(from, TriggerRevoke)
		if err != nil {
			t.Fatalf("Find(%q, revoke) returned %v", from, err)
		}
		if tr.To != StateRevoked {
			t.Fatalf("revoke from %q leads to %q", from, tr.To)
		}
	}
}

func TestOnlyGovernanceMayApproveOrRevoke(t *testing.T) {
	// Capability-granting transitions are governance decisions. An institution
	// must not be able to approve or revoke itself.
	for _, tc := range []struct {
		from    State
		trigger fsm.Trigger
	}{
		{StatePendingVerification, TriggerApprove},
		{StatePendingVerification, TriggerReject},
		{StateActive, TriggerRevoke},
		{StateSuspended, TriggerReinstate},
	} {
		tr, err := Machine.Find(tc.from, tc.trigger)
		if err != nil {
			t.Fatalf("Find(%q, %q) returned %v", tc.from, tc.trigger, err)
		}
		if err := fsm.CheckActor(tr, fsm.ActorGovernance); err != nil {
			t.Errorf("governance may not %q from %q: %v", tc.trigger, tc.from, err)
		}
		if err := fsm.CheckActor(tr, fsm.ActorInstitution); err == nil {
			t.Errorf("an institution was permitted to %q itself from %q", tc.trigger, tc.from)
		}
	}
}

func TestInstitutionMaySuspendItself(t *testing.T) {
	// Self-suspension is allowed, with an admin co-signature enforced above
	// this layer; it is the one transition an institution can start.
	tr, err := Machine.Find(StateActive, TriggerSuspend)
	if err != nil {
		t.Fatalf("Find returned %v", err)
	}
	for _, actor := range []fsm.ActorKind{fsm.ActorGovernance, fsm.ActorInstitution} {
		if err := fsm.CheckActor(tr, actor); err != nil {
			t.Errorf("actor %q should be permitted to suspend: %v", actor, err)
		}
	}
	if err := fsm.CheckActor(tr, fsm.ActorHolder); err == nil {
		t.Error("a holder was permitted to suspend an institution")
	}
}

func TestEveryTransitionNamesAnEventAndAuditType(t *testing.T) {
	// A state change that leaves no trace defeats the audit design, so this is
	// asserted per transition rather than trusted to the kernel's validation.
	var names []string
	for _, tr := range Machine.Transitions() {
		if tr.Event == "" || tr.Audit == "" {
			t.Errorf("transition %q lacks an event or audit name", tr.Trigger)
		}
		names = append(names, tr.Audit)
	}
	sort.Strings(names)

	for i := 1; i < len(names); i++ {
		if names[i] == names[i-1] {
			t.Errorf("audit type %q is used by more than one transition", names[i])
		}
	}
}

func TestRegisteredWithTheSchemaParityRegistry(t *testing.T) {
	for _, b := range fsm.Registry() {
		if b.Aggregate != "institution" {
			continue
		}
		if b.Table != "institutions" || b.Column != "state" {
			t.Fatalf("institution bound to %s.%s", b.Table, b.Column)
		}
		return
	}
	t.Fatal("institution machine is not registered; the schema parity test would skip it")
}
