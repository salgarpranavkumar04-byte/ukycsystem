package schemacheck_test

import (
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The exhaustive transition suite, driven by the registry rather than written
// per aggregate.
//
// Every machine that registers itself is covered the moment it registers, so a
// new aggregate cannot arrive without its legality being checked — which is the
// failure mode a hand-written suite per aggregate eventually has.
//
// Aggregates are registered by the blank imports in doc.go.

func machines(t *testing.T) []fsm.Binding {
	t.Helper()
	bindings := fsm.Registry()
	if len(bindings) == 0 {
		t.Fatal("no machines are registered; the blank imports in doc.go are missing")
	}
	return bindings
}

func TestEveryDeclaredTransitionIsLegal(t *testing.T) {
	for _, b := range machines(t) {
		t.Run(b.Aggregate, func(t *testing.T) {
			for _, tr := range b.Machine.Triples() {
				if tr.From == "" {
					continue // creations are resolved by trigger, not from a state
				}
				got, ok := b.Machine.Lookup(tr.From, tr.Trigger)
				if !ok {
					t.Errorf("%s: declared transition %s --%s--> %s does not resolve",
						b.Aggregate, tr.From, tr.Trigger, tr.To)
					continue
				}
				if got.To != tr.To {
					t.Errorf("%s: %s --%s--> resolved to %s, declared %s",
						b.Aggregate, tr.From, tr.Trigger, got.To, tr.To)
				}
			}
		})
	}
}

func TestEveryUndeclaredTransitionIsRejected(t *testing.T) {
	// The whole cross product of states and triggers. Anything the table does
	// not declare must be refused, or the machine is advisory rather than
	// enforcing.
	for _, b := range machines(t) {
		t.Run(b.Aggregate, func(t *testing.T) {
			declared := map[string]string{}
			for _, tr := range b.Machine.Triples() {
				if tr.From != "" {
					declared[tr.From+"|"+tr.Trigger] = tr.To
				}
			}

			var checked int
			for _, state := range b.States {
				for _, trigger := range b.Machine.Triggers() {
					_, legal := b.Machine.Lookup(state, trigger)
					_, isDeclared := declared[state+"|"+trigger]
					if legal != isDeclared {
						t.Errorf("%s: %s --%s--> legal=%v, declared=%v",
							b.Aggregate, state, trigger, legal, isDeclared)
					}
					checked++
				}
			}
			if checked == 0 {
				t.Errorf("%s: no state/trigger pairs were checked", b.Aggregate)
			}
			t.Logf("%s: %d state/trigger pairs checked, %d legal", b.Aggregate, checked, len(declared))
		})
	}
}

func TestTerminalStatesAcceptNothing(t *testing.T) {
	for _, b := range machines(t) {
		t.Run(b.Aggregate, func(t *testing.T) {
			var terminals int
			for _, state := range b.States {
				if !b.Machine.IsTerminalState(state) {
					continue
				}
				terminals++
				for _, trigger := range b.Machine.Triggers() {
					if _, legal := b.Machine.Lookup(state, trigger); legal {
						t.Errorf("%s: terminal state %s accepts %s", b.Aggregate, state, trigger)
					}
				}
			}
			if terminals == 0 {
				t.Errorf("%s: no terminal states; a lifecycle that cannot end is a leak", b.Aggregate)
			}
		})
	}
}

func TestEveryStateIsReachableAndEveryTransitionIsAccountable(t *testing.T) {
	for _, b := range machines(t) {
		t.Run(b.Aggregate, func(t *testing.T) {
			reachable := map[string]bool{}
			for _, tr := range b.Machine.Triples() {
				reachable[tr.To] = true

				if tr.Event == "" || tr.Audit == "" {
					t.Errorf("%s: transition %s --%s--> %s names no event or audit type",
						b.Aggregate, tr.From, tr.Trigger, tr.To)
				}
				if len(tr.Actors) == 0 {
					t.Errorf("%s: transition %s --%s--> %s permits no actor",
						b.Aggregate, tr.From, tr.Trigger, tr.To)
				}
			}

			for _, state := range b.States {
				if !reachable[state] && !b.Machine.IsInitialState(state) {
					t.Errorf("%s: state %s is not the target of any transition and is not initial",
						b.Aggregate, state)
				}
			}
		})
	}
}

func TestEveryRegisteredMachineHasADesignReference(t *testing.T) {
	// A table nobody can trace back to a design section is a table nobody can
	// review against one.
	for _, b := range machines(t) {
		if b.Doc == "" {
			t.Errorf("%s: no design reference", b.Aggregate)
		}
	}
}
