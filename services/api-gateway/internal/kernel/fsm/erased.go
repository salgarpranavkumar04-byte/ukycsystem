package fsm

import "sort"

// The type-erased view of a machine.
//
// Machines are generic over their state type, which is what makes passing a
// session id where a check id belongs a compile error. It also means a test or
// a tool cannot hold two machines in one slice. This view gives up the type
// safety deliberately and only where it buys something: a conformance suite
// that runs over every registered machine, so a new aggregate is covered the
// moment it is registered rather than when someone remembers to write its
// tests.

// Triple is one declared transition, as strings.
type Triple struct {
	From    string // empty for a creation
	Trigger string
	To      string
	Actors  []string
	Event   string
	Audit   string
}

// Erased is the string-level view of a machine.
type Erased interface {
	Described

	// Triples lists every declared (from, trigger, to), one per from-state, so
	// a transition legal from three states appears three times.
	Triples() []Triple
	// Triggers lists every trigger the machine declares, sorted.
	Triggers() []string
	// Lookup resolves a transition by string, returning whether it is legal.
	Lookup(from, trigger string) (Triple, bool)
	// IsTerminalState reports whether a state is terminal.
	IsTerminalState(state string) bool
	// IsInitialState reports whether a state is initial.
	IsInitialState(state string) bool
}

// Triples implements Erased.
func (m *Machine[S]) Triples() []Triple {
	var out []Triple
	for _, tr := range m.transitions {
		actors := make([]string, 0, len(tr.Actors))
		for _, a := range tr.Actors {
			actors = append(actors, string(a))
		}
		if tr.IsCreation() {
			out = append(out, Triple{
				Trigger: string(tr.Trigger), To: string(tr.To),
				Actors: actors, Event: tr.Event, Audit: tr.Audit,
			})
			continue
		}
		for _, from := range tr.From {
			out = append(out, Triple{
				From: string(from), Trigger: string(tr.Trigger), To: string(tr.To),
				Actors: actors, Event: tr.Event, Audit: tr.Audit,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].Trigger < out[j].Trigger
	})
	return out
}

// Triggers implements Erased.
func (m *Machine[S]) Triggers() []string {
	seen := map[string]struct{}{}
	var out []string
	for _, tr := range m.transitions {
		name := string(tr.Trigger)
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Lookup implements Erased.
func (m *Machine[S]) Lookup(from, trigger string) (Triple, bool) {
	tr, err := m.Find(S(from), Trigger(trigger))
	if err != nil {
		return Triple{}, false
	}
	actors := make([]string, 0, len(tr.Actors))
	for _, a := range tr.Actors {
		actors = append(actors, string(a))
	}
	return Triple{
		From: from, Trigger: trigger, To: string(tr.To),
		Actors: actors, Event: tr.Event, Audit: tr.Audit,
	}, true
}

// IsTerminalState implements Erased.
func (m *Machine[S]) IsTerminalState(state string) bool { return m.IsTerminal(S(state)) }

// IsInitialState implements Erased.
func (m *Machine[S]) IsInitialState(state string) bool {
	kind, known := m.Kind(S(state))
	return known && kind == KindInitial
}
