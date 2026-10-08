// Package fsm holds the state-machine kernel every aggregate plugs into.
//
// Transitions are declared as static Go tables, not as configuration. Which
// state changes are legal is security logic: it decides whether a credential
// can be issued unsigned, whether consent can be granted without a verified
// holder, whether a transfer can be authorised after revocation. Runtime-editable
// tables would make that logic changeable without a code review, so the tables
// are compiled in and validated at start-up (ADR-025).
//
// A machine here answers only "is this transition legal, and who may trigger
// it". Applying one — the optimistic-concurrency update, the domain event, the
// audit record and the outbox row, all in a single transaction — belongs to the
// applier that sits on top of this package.
//
// The validation rules below deliberately mirror the checks run against the
// state-machine tables in docs/phase-1/10-state-machines.md, so the written
// design and the executable design fail in the same way when they disagree.
package fsm

import (
	"fmt"
	"sort"
	"strings"
)

// Trigger names the command that drives a transition, for example "activate".
type Trigger string

// ActorKind is the class of principal permitted to trigger a transition.
// Authorisation proper (which tenant, which role) is enforced above this
// package; this is the coarse "could an actor of this kind ever do it" gate.
type ActorKind string

const (
	ActorInstitution ActorKind = "INSTITUTION"
	ActorIssuer      ActorKind = "ISSUER"
	ActorRelier      ActorKind = "RELIER"
	ActorReviewer    ActorKind = "REVIEWER"
	ActorHolder      ActorKind = "HOLDER"
	ActorGovernance  ActorKind = "GOVERNANCE"
	ActorService     ActorKind = "SERVICE"
	ActorAgent       ActorKind = "AGENT"
	ActorTrustSigner ActorKind = "TRUST_SIGNER"
)

// StateKind classifies a state within its lifecycle.
type StateKind uint8

const (
	// KindIntermediate is a state with both incoming and outgoing transitions.
	KindIntermediate StateKind = iota
	// KindInitial is where an aggregate is created. It has no incoming
	// transition from another state, only a creation transition.
	KindInitial
	// KindTerminal is final: no transition may leave it.
	KindTerminal
)

func (k StateKind) String() string {
	switch k {
	case KindInitial:
		return "initial"
	case KindTerminal:
		return "terminal"
	default:
		return "intermediate"
	}
}

// StateSpec declares one state and its role in the lifecycle.
type StateSpec[S ~string] struct {
	State S
	Kind  StateKind
	// Doc is the one-line meaning from the design document. It is carried here
	// so the table is readable on its own and so generated diagrams and
	// constraint comments do not have to be written twice.
	Doc string
	// Reenterable marks an initial state that is also where the aggregate
	// rests between excursions, so a transition may return to it: a credential
	// is created ACTIVE and reinstated to ACTIVE (§30.13). Only an initial state
	// may declare it, and each must be declared: the default stays "entered
	// only by creation".
	Reenterable bool
}

// Transition declares one legal state change.
//
// A transition with no From states is a creation: it brings the aggregate into
// existence in state To, which must be an initial state.
type Transition[S ~string] struct {
	Trigger Trigger
	From    []S
	To      S
	Actors  []ActorKind
	// Event is the PascalCase domain event name, Audit the UPPER_SNAKE audit
	// type. Both are required: a state change that leaves no trace is exactly
	// what the audit design exists to prevent.
	Event string
	Audit string
	// Doc records why the transition exists when that is not obvious.
	Doc string
}

// IsCreation reports whether the transition creates the aggregate.
func (t Transition[S]) IsCreation() bool { return len(t.From) == 0 }

// Definition is the declarative input to New.
type Definition[S ~string] struct {
	// Name identifies the aggregate, e.g. "institution". Used in errors.
	Name string
	// Doc points at the design section this table implements.
	Doc         string
	States      []StateSpec[S]
	Transitions []Transition[S]
}

type transitionKey[S ~string] struct {
	from    S
	trigger Trigger
}

// Machine is a validated, immutable state machine.
type Machine[S ~string] struct {
	name        string
	doc         string
	kinds       map[S]StateKind
	docs        map[S]string
	ordered     []S
	byKey       map[transitionKey[S]]Transition[S]
	creations   map[Trigger]Transition[S]
	transitions []Transition[S]
}

// New validates a definition and returns the machine it describes.
//
// Validation is strict on purpose. Most of these rules catch a table that
// describes an unreachable or inescapable state, which in a lifecycle this
// size is far easier to introduce than to notice.
func New[S ~string](def Definition[S]) (*Machine[S], error) {
	if strings.TrimSpace(def.Name) == "" {
		return nil, fmt.Errorf("fsm: definition needs a name")
	}
	if len(def.States) == 0 {
		return nil, fmt.Errorf("fsm[%s]: no states declared", def.Name)
	}

	m := &Machine[S]{
		name:        def.Name,
		doc:         def.Doc,
		kinds:       make(map[S]StateKind, len(def.States)),
		docs:        make(map[S]string, len(def.States)),
		ordered:     make([]S, 0, len(def.States)),
		byKey:       make(map[transitionKey[S]]Transition[S], len(def.Transitions)),
		creations:   make(map[Trigger]Transition[S]),
		transitions: make([]Transition[S], 0, len(def.Transitions)),
	}

	reenterable := make(map[S]bool, len(def.States))
	for _, spec := range def.States {
		if strings.TrimSpace(string(spec.State)) == "" {
			return nil, fmt.Errorf("fsm[%s]: a state has an empty name", def.Name)
		}
		if _, dup := m.kinds[spec.State]; dup {
			return nil, fmt.Errorf("fsm[%s]: state %q declared twice", def.Name, spec.State)
		}
		if spec.Reenterable && spec.Kind != KindInitial {
			return nil, fmt.Errorf("fsm[%s]: state %q is re-enterable but not initial", def.Name, spec.State)
		}
		m.kinds[spec.State] = spec.Kind
		m.docs[spec.State] = spec.Doc
		reenterable[spec.State] = spec.Reenterable
		m.ordered = append(m.ordered, spec.State)
	}

	// Counted per state so unreachable and inescapable states can be reported.
	incoming := make(map[S]int, len(def.States))
	outgoing := make(map[S]int, len(def.States))
	// Terminal states a creation lands in are reachable without an incoming
	// transition.
	createdTerminal := make(map[S]bool)

	for i, tr := range def.Transitions {
		where := fmt.Sprintf("fsm[%s] transition %d (%s)", def.Name, i, tr.Trigger)

		if strings.TrimSpace(string(tr.Trigger)) == "" {
			return nil, fmt.Errorf("%s: trigger is empty", where)
		}
		if _, known := m.kinds[tr.To]; !known {
			return nil, fmt.Errorf("%s: target state %q is not declared", where, tr.To)
		}
		if len(tr.Actors) == 0 {
			// An unstated actor set would read as "anyone", which is never what
			// a security-relevant transition means.
			return nil, fmt.Errorf("%s: no actors declared; state a permitted actor kind explicitly", where)
		}
		if strings.TrimSpace(tr.Event) == "" || strings.TrimSpace(tr.Audit) == "" {
			return nil, fmt.Errorf("%s: both Event and Audit names are required", where)
		}

		if tr.IsCreation() {
			// A creation targets an initial state, or a terminal one. Some records
			// are born final: a score that was never computed because a gate
			// failed has nothing left to happen to it. Creating into an
			// intermediate state is still refused, because that state would then
			// be reachable both by creation and by transition, and "how did this
			// get here" would stop having one answer.
			switch m.kinds[tr.To] {
			case KindInitial:
			case KindTerminal:
				createdTerminal[tr.To] = true
			default:
				return nil, fmt.Errorf("%s: creates into %q, which is neither an initial nor a terminal state", where, tr.To)
			}
			if _, dup := m.creations[tr.Trigger]; dup {
				return nil, fmt.Errorf("%s: duplicate creation trigger %q", where, tr.Trigger)
			}
			m.creations[tr.Trigger] = tr
			m.transitions = append(m.transitions, tr)
			continue
		}

		// An initial state is entered only by creation. It may loop on itself —
		// a transition that changes the row but not the state, such as a
		// provisional block reserving its subject — because a loop enters it
		// from nowhere else. A state declared re-enterable is also a resting
		// state, and may be returned to.
		if m.kinds[tr.To] == KindInitial && !selfLoop(tr) && !reenterable[tr.To] {
			return nil, fmt.Errorf("%s: targets initial state %q; initial states are reached only by creation, or by a loop on themselves", where, tr.To)
		}

		seenFrom := make(map[S]struct{}, len(tr.From))
		for _, from := range tr.From {
			kind, known := m.kinds[from]
			if !known {
				return nil, fmt.Errorf("%s: source state %q is not declared", where, from)
			}
			if kind == KindTerminal {
				return nil, fmt.Errorf("%s: leaves terminal state %q", where, from)
			}
			if _, dup := seenFrom[from]; dup {
				return nil, fmt.Errorf("%s: source state %q listed twice", where, from)
			}
			seenFrom[from] = struct{}{}

			key := transitionKey[S]{from: from, trigger: tr.Trigger}
			if existing, dup := m.byKey[key]; dup {
				return nil, fmt.Errorf(
					"fsm[%s]: trigger %q from state %q is ambiguous: it leads to both %q and %q",
					def.Name, tr.Trigger, from, existing.To, tr.To)
			}
			m.byKey[key] = tr

			incoming[tr.To]++
			if from != tr.To {
				outgoing[from]++
			}
		}
		m.transitions = append(m.transitions, tr)
	}

	if len(m.creations) == 0 {
		return nil, fmt.Errorf("fsm[%s]: no creation transition; the aggregate could never exist", def.Name)
	}

	for _, spec := range def.States {
		switch spec.Kind {
		case KindInitial:
			// Reached by creation, so incoming transitions are not required.
		case KindTerminal, KindIntermediate:
			if incoming[spec.State] == 0 && !createdTerminal[spec.State] {
				return nil, fmt.Errorf(
					"fsm[%s]: state %q (%s) is unreachable: nothing transitions into it",
					def.Name, spec.State, spec.Kind)
			}
		}

		if spec.Kind != KindTerminal && outgoing[spec.State] == 0 {
			return nil, fmt.Errorf(
				"fsm[%s]: state %q (%s) is a dead end: no transition leaves it, and it is not terminal",
				def.Name, spec.State, spec.Kind)
		}
	}

	return m, nil
}

// selfLoop reports whether a transition only ever returns to where it started.
func selfLoop[S ~string](tr Transition[S]) bool {
	for _, from := range tr.From {
		if from != tr.To {
			return false
		}
	}
	return len(tr.From) > 0
}

// MustNew is New for package-level tables, where an invalid definition is a
// programming error that should stop the process at start-up rather than
// surface on the first request that happens to hit the bad transition.
func MustNew[S ~string](def Definition[S]) *Machine[S] {
	m, err := New(def)
	if err != nil {
		panic(err)
	}
	return m
}

// Name returns the aggregate name.
func (m *Machine[S]) Name() string { return m.name }

// Doc returns the design reference for this machine.
func (m *Machine[S]) Doc() string { return m.doc }

// States returns every declared state in declaration order.
func (m *Machine[S]) States() []S {
	out := make([]S, len(m.ordered))
	copy(out, m.ordered)
	return out
}

// SortedStates returns every declared state in lexical order, which is the
// form used for generated SQL so the output is stable across builds.
func (m *Machine[S]) SortedStates() []string {
	out := make([]string, 0, len(m.ordered))
	for _, s := range m.ordered {
		out = append(out, string(s))
	}
	sort.Strings(out)
	return out
}

// Kind reports a state's classification.
func (m *Machine[S]) Kind(s S) (StateKind, bool) {
	k, ok := m.kinds[s]
	return k, ok
}

// IsTerminal reports whether the state is final.
func (m *Machine[S]) IsTerminal(s S) bool { return m.kinds[s] == KindTerminal }

// Transitions returns every declared transition.
func (m *Machine[S]) Transitions() []Transition[S] {
	out := make([]Transition[S], len(m.transitions))
	copy(out, m.transitions)
	return out
}

// Creation resolves a creation trigger.
func (m *Machine[S]) Creation(trigger Trigger) (Transition[S], error) {
	tr, ok := m.creations[trigger]
	if !ok {
		return Transition[S]{}, &Error{
			Code:    CodeIllegalTransition,
			Reason:  "UNKNOWN_CREATION_TRIGGER",
			Message: fmt.Sprintf("%s has no creation trigger %q", m.name, trigger),
		}
	}
	return tr, nil
}

// Find resolves the transition for a trigger applied in a given state.
//
// The error distinguishes the two cases a caller cares about: the aggregate is
// already finished, or the trigger simply does not apply here. Both are
// illegal, but only the first tells the caller that retrying is pointless.
func (m *Machine[S]) Find(from S, trigger Trigger) (Transition[S], error) {
	kind, known := m.kinds[from]
	if !known {
		return Transition[S]{}, &Error{
			Code:    CodeIllegalTransition,
			Reason:  "UNKNOWN_STATE",
			Message: fmt.Sprintf("%s has no state %q", m.name, from),
		}
	}

	if tr, ok := m.byKey[transitionKey[S]{from: from, trigger: trigger}]; ok {
		return tr, nil
	}

	if kind == KindTerminal {
		return Transition[S]{}, &Error{
			Code:    CodeIllegalTransition,
			Reason:  "TERMINAL_STATE",
			Message: fmt.Sprintf("%s is in terminal state %q; %q cannot be applied", m.name, from, trigger),
		}
	}
	return Transition[S]{}, &Error{
		Code:   CodeIllegalTransition,
		Reason: "TRIGGER_NOT_APPLICABLE",
		Message: fmt.Sprintf("%s cannot apply %q from state %q; permitted triggers are %s",
			m.name, trigger, from, strings.Join(m.TriggersFrom(from), ", ")),
	}
}

// CanTransition reports whether any trigger leads from one state to another.
// Useful for assertions and diagram generation, not for authorisation.
func (m *Machine[S]) CanTransition(from, to S) bool {
	for _, tr := range m.transitions {
		if tr.To != to {
			continue
		}
		for _, f := range tr.From {
			if f == from {
				return true
			}
		}
	}
	return false
}

// TriggersFrom lists the triggers available from a state, in lexical order.
func (m *Machine[S]) TriggersFrom(from S) []string {
	var out []string
	for key := range m.byKey {
		if key.from == from {
			out = append(out, string(key.trigger))
		}
	}
	sort.Strings(out)
	return out
}

// CheckActor reports whether an actor kind may trigger a transition.
func CheckActor[S ~string](tr Transition[S], actor ActorKind) error {
	for _, a := range tr.Actors {
		if a == actor {
			return nil
		}
	}
	permitted := make([]string, 0, len(tr.Actors))
	for _, a := range tr.Actors {
		permitted = append(permitted, string(a))
	}
	return &Error{
		Code:   CodeForbidden,
		Reason: "ACTOR_NOT_PERMITTED",
		Message: fmt.Sprintf("actor %q may not trigger %q; permitted actor kinds are %s",
			actor, tr.Trigger, strings.Join(permitted, ", ")),
	}
}
