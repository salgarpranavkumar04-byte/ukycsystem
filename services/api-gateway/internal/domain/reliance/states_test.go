package reliance

import (
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// §30.11, row by row: what a link can become, and who may make it so. The
// shape of this machine is the graph's privacy: a link is the relier's to
// suspend or revoke, the holder's to challenge, and the platform's to expire —
// and nobody's to create through an API.
func TestTheLinkMachineIsTheDesignsTable(t *testing.T) {
	rows := []struct {
		from    State
		trigger fsm.Trigger
		to      State
	}{
		{"", TriggerCreate, StateActive},
		{StateActive, TriggerAppendBasis, StateActive},
		{StateExpired, TriggerRenew, StateActive},
		{StateActive, TriggerSuspend, StateSuspended},
		{StateSuspended, TriggerReinstate, StateActive},
		{StateActive, TriggerRevoke, StateRevoked},
		{StateSuspended, TriggerRevoke, StateRevoked},
		{StateActive, TriggerExpire, StateExpired},
		{StateActive, TriggerRetentionOnly, StateRetentionOnly},
		{StateSuspended, TriggerRetentionOnly, StateRetentionOnly},
		{StateExpired, TriggerRetentionOnly, StateRetentionOnly},
		{StateRetentionOnly, TriggerClose, StateClosed},
		{StateRevoked, TriggerClose, StateClosed},
	}
	for _, tc := range rows {
		if tc.from == "" {
			continue // creations resolve by trigger
		}
		got, ok := Machine.Lookup(string(tc.from), string(tc.trigger))
		if !ok || got.To != string(tc.to) {
			t.Errorf("%s --%s--> %v (%v), want %s", tc.from, tc.trigger, got.To, ok, tc.to)
		}
	}
	// And nothing beyond the table: a machine with one extra row is a link
	// that can come back from a state the design says it never leaves.
	key := func(from, trigger, to string) string { return from + " --" + trigger + "--> " + to }
	want := map[string]bool{}
	for _, tc := range rows {
		want[key(string(tc.from), string(tc.trigger), string(tc.to))] = true
	}
	for _, tr := range Machine.Triples() {
		if k := key(tr.From, tr.Trigger, tr.To); !want[k] {
			t.Errorf("the machine allows %s, which §30.11 does not", k)
		} else {
			delete(want, k)
		}
	}
	for k := range want {
		t.Errorf("the machine is missing %s", k)
	}

	// And what the table does not allow.
	for _, tc := range []struct {
		from    State
		trigger fsm.Trigger
	}{
		{StateClosed, TriggerReinstate},
		{StateRevoked, TriggerReinstate},
		{StateRetentionOnly, TriggerReinstate},
		{StateExpired, TriggerSuspend},
		{StateClosed, TriggerAppendBasis},
		{StateRevoked, TriggerAppendBasis},
	} {
		if _, ok := Machine.Lookup(string(tc.from), string(tc.trigger)); ok {
			t.Errorf("%s --%s--> is allowed", tc.from, tc.trigger)
		}
	}
}

// The Phase 5 states are in neither the machine nor anything that could reach
// them: a match-derived link needs its own ADR first (§9.3).
func TestThePhaseFiveStatesAreAbsent(t *testing.T) {
	for _, reserved := range []State{"PROPOSED", "MATCH_EVIDENCE_PENDING", "REJECTED"} {
		for _, s := range Machine.SortedStates() {
			if s == string(reserved) {
				t.Errorf("%s is in the machine", reserved)
			}
		}
	}
}

// Who may do what (§30.11). A holder may challenge a link — and nothing else;
// an issuer may do nothing to it at all.
func TestOnlyTheRightActorsMoveALink(t *testing.T) {
	allowed := func(trigger fsm.Trigger, actor fsm.ActorKind) bool {
		for _, tr := range Machine.Triples() {
			if tr.Trigger != string(trigger) {
				continue
			}
			for _, kind := range tr.Actors {
				if kind == string(actor) {
					return true
				}
			}
		}
		return false
	}
	if !allowed(TriggerSuspend, fsm.ActorHolder) {
		t.Error("a holder cannot challenge a link")
	}
	for _, trigger := range []fsm.Trigger{TriggerCreate, TriggerAppendBasis, TriggerRenew, TriggerReinstate,
		TriggerRevoke, TriggerExpire, TriggerRetentionOnly, TriggerClose} {
		if allowed(trigger, fsm.ActorHolder) {
			t.Errorf("a holder may %s", trigger)
		}
	}
	for _, trigger := range []fsm.Trigger{TriggerCreate, TriggerAppendBasis, TriggerRenew, TriggerSuspend,
		TriggerReinstate, TriggerRevoke, TriggerExpire, TriggerRetentionOnly, TriggerClose} {
		if allowed(trigger, fsm.ActorIssuer) {
			t.Errorf("an issuer may %s a relier's link", trigger)
		}
	}
	// The router may clear only what §8.4 gives it — a suspension it made
	// because the issuer suspended the credential, since reinstated.
	if !allowed(TriggerReinstate, fsm.ActorService) {
		t.Error("the router cannot clear its own upstream suspension")
	}
	// Creation, expiry, retention and closure are the platform's alone.
	for _, trigger := range []fsm.Trigger{TriggerCreate, TriggerExpire, TriggerRetentionOnly, TriggerClose} {
		if allowed(trigger, fsm.ActorRelier) {
			t.Errorf("a relier may %s", trigger)
		}
	}
}
