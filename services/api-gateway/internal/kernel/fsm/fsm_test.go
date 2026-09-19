package fsm

import (
	"errors"
	"strings"
	"testing"
)

type st string

const (
	sNew   st = "NEW"
	sOpen  st = "OPEN"
	sHeld  st = "HELD"
	sDone  st = "DONE"
	sVoid  st = "VOID"
	sOrphn st = "ORPHAN"
)

// valid is a small well-formed machine used by the lookup tests.
func valid() Definition[st] {
	return Definition[st]{
		Name: "probe",
		Doc:  "test fixture",
		States: []StateSpec[st]{
			{State: sNew, Kind: KindInitial},
			{State: sOpen, Kind: KindIntermediate},
			{State: sHeld, Kind: KindIntermediate},
			{State: sDone, Kind: KindTerminal},
			{State: sVoid, Kind: KindTerminal},
		},
		Transitions: []Transition[st]{
			{Trigger: "create", To: sNew, Actors: []ActorKind{ActorService}, Event: "Created", Audit: "CREATED"},
			{Trigger: "open", From: []st{sNew}, To: sOpen, Actors: []ActorKind{ActorInstitution}, Event: "Opened", Audit: "OPENED"},
			{Trigger: "hold", From: []st{sOpen}, To: sHeld, Actors: []ActorKind{ActorReviewer}, Event: "Held", Audit: "HELD"},
			{Trigger: "release", From: []st{sHeld}, To: sOpen, Actors: []ActorKind{ActorReviewer}, Event: "Released", Audit: "RELEASED"},
			{Trigger: "finish", From: []st{sOpen, sHeld}, To: sDone, Actors: []ActorKind{ActorService}, Event: "Finished", Audit: "FINISHED"},
			{Trigger: "cancel", From: []st{sNew, sOpen, sHeld}, To: sVoid, Actors: []ActorKind{ActorInstitution}, Event: "Cancelled", Audit: "CANCELLED"},
		},
	}
}

func TestValidDefinitionBuilds(t *testing.T) {
	m, err := New(valid())
	if err != nil {
		t.Fatalf("New returned %v", err)
	}
	if m.Name() != "probe" {
		t.Errorf("Name() = %q", m.Name())
	}
	if got := len(m.States()); got != 5 {
		t.Errorf("States() returned %d states, want 5", got)
	}
	if !m.IsTerminal(sDone) || m.IsTerminal(sOpen) {
		t.Error("IsTerminal is wrong")
	}
}

// Each case mutates the valid definition in exactly one way, so a failure names
// the specific rule that stopped catching its mistake.
func TestNewRejectsMalformedDefinitions(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Definition[st])
		expect string
	}{
		"no name": {
			mutate: func(d *Definition[st]) { d.Name = " " },
			expect: "needs a name",
		},
		"no states": {
			mutate: func(d *Definition[st]) { d.States = nil },
			expect: "no states declared",
		},
		"duplicate state": {
			mutate: func(d *Definition[st]) {
				d.States = append(d.States, StateSpec[st]{State: sOpen, Kind: KindIntermediate})
			},
			expect: "declared twice",
		},
		"empty trigger": {
			mutate: func(d *Definition[st]) { d.Transitions[1].Trigger = "" },
			expect: "trigger is empty",
		},
		"undeclared target": {
			mutate: func(d *Definition[st]) { d.Transitions[1].To = "NOWHERE" },
			expect: "target state",
		},
		"undeclared source": {
			mutate: func(d *Definition[st]) { d.Transitions[1].From = []st{"NOWHERE"} },
			expect: "source state",
		},
		"no actors": {
			mutate: func(d *Definition[st]) { d.Transitions[1].Actors = nil },
			expect: "no actors declared",
		},
		"missing event name": {
			mutate: func(d *Definition[st]) { d.Transitions[1].Event = "" },
			expect: "Event and Audit",
		},
		"missing audit name": {
			mutate: func(d *Definition[st]) { d.Transitions[1].Audit = "" },
			expect: "Event and Audit",
		},
		"ambiguous trigger": {
			// Two transitions sharing (from, trigger) would make the next state
			// depend on table order.
			mutate: func(d *Definition[st]) {
				d.Transitions = append(d.Transitions, Transition[st]{
					Trigger: "open", From: []st{sNew}, To: sHeld,
					Actors: []ActorKind{ActorService}, Event: "E", Audit: "A",
				})
			},
			expect: "ambiguous",
		},
		"duplicate source in one transition": {
			mutate: func(d *Definition[st]) { d.Transitions[4].From = []st{sOpen, sOpen} },
			expect: "listed twice",
		},
		"leaves terminal state": {
			mutate: func(d *Definition[st]) {
				d.Transitions = append(d.Transitions, Transition[st]{
					Trigger: "reopen", From: []st{sDone}, To: sOpen,
					Actors: []ActorKind{ActorService}, Event: "E", Audit: "A",
				})
			},
			expect: "leaves terminal state",
		},
		"targets an initial state": {
			mutate: func(d *Definition[st]) {
				d.Transitions = append(d.Transitions, Transition[st]{
					Trigger: "restart", From: []st{sOpen}, To: sNew,
					Actors: []ActorKind{ActorService}, Event: "E", Audit: "A",
				})
			},
			expect: "initial state",
		},
		// A loop that also enters from elsewhere is still an entry.
		"targets an initial state from itself and another": {
			mutate: func(d *Definition[st]) {
				d.Transitions = append(d.Transitions, Transition[st]{
					Trigger: "rewind", From: []st{sNew, sOpen}, To: sNew,
					Actors: []ActorKind{ActorService}, Event: "E", Audit: "A",
				})
			},
			expect: "initial state",
		},
		"creation into an intermediate state": {
			mutate: func(d *Definition[st]) { d.Transitions[0].To = sOpen },
			expect: "neither an initial nor a terminal state",
		},
		"duplicate creation trigger": {
			mutate: func(d *Definition[st]) {
				d.Transitions = append(d.Transitions, Transition[st]{
					Trigger: "create", To: sNew,
					Actors: []ActorKind{ActorService}, Event: "E", Audit: "A",
				})
			},
			expect: "duplicate creation trigger",
		},
		"no creation transition": {
			mutate: func(d *Definition[st]) { d.Transitions = d.Transitions[1:] },
			expect: "no creation transition",
		},
		"unreachable state": {
			mutate: func(d *Definition[st]) {
				d.States = append(d.States, StateSpec[st]{State: sOrphn, Kind: KindTerminal})
			},
			expect: "unreachable",
		},
		"dead end": {
			// Reachable but inescapable, and not declared terminal: almost
			// always a missing transition rather than an intended trap.
			mutate: func(d *Definition[st]) {
				d.States = append(d.States, StateSpec[st]{State: sOrphn, Kind: KindIntermediate})
				d.Transitions = append(d.Transitions, Transition[st]{
					Trigger: "strand", From: []st{sOpen}, To: sOrphn,
					Actors: []ActorKind{ActorService}, Event: "E", Audit: "A",
				})
			},
			expect: "dead end",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			def := valid()
			tc.mutate(&def)

			_, err := New(def)
			if err == nil {
				t.Fatalf("New accepted a definition that %s", name)
			}
			if !strings.Contains(err.Error(), tc.expect) {
				t.Fatalf("error %q does not mention %q", err, tc.expect)
			}
		})
	}
}

func TestSelfTransitionDoesNotSatisfyTheDeadEndRule(t *testing.T) {
	// A state whose only outgoing transition returns to itself is still a trap.
	def := valid()
	def.States = append(def.States, StateSpec[st]{State: sOrphn, Kind: KindIntermediate})
	def.Transitions = append(def.Transitions,
		Transition[st]{Trigger: "strand", From: []st{sOpen}, To: sOrphn,
			Actors: []ActorKind{ActorService}, Event: "E", Audit: "A"},
		Transition[st]{Trigger: "spin", From: []st{sOrphn}, To: sOrphn,
			Actors: []ActorKind{ActorService}, Event: "E", Audit: "A"},
	)

	if _, err := New(def); err == nil || !strings.Contains(err.Error(), "dead end") {
		t.Fatalf("New returned %v, want a dead-end rejection", err)
	}
}

func TestMustNewPanicsOnBadDefinition(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("MustNew did not panic on an invalid definition")
		}
	}()
	def := valid()
	def.Transitions = nil
	MustNew(def)
}

func TestFindResolvesLegalTransitions(t *testing.T) {
	m := MustNew(valid())

	tr, err := m.Find(sOpen, "hold")
	if err != nil {
		t.Fatalf("Find returned %v", err)
	}
	if tr.To != sHeld {
		t.Errorf("Find(OPEN, hold).To = %q, want HELD", tr.To)
	}
}

func TestFindRejectsIllegalTransitions(t *testing.T) {
	m := MustNew(valid())

	cases := map[string]struct {
		from    st
		trigger Trigger
		reason  string
	}{
		"trigger does not apply here": {from: sNew, trigger: "hold", reason: "TRIGGER_NOT_APPLICABLE"},
		"aggregate already finished":  {from: sDone, trigger: "hold", reason: "TERMINAL_STATE"},
		"unknown current state":       {from: "MYSTERY", trigger: "hold", reason: "UNKNOWN_STATE"},
		"unknown trigger":             {from: sOpen, trigger: "levitate", reason: "TRIGGER_NOT_APPLICABLE"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := m.Find(tc.from, tc.trigger)
			if err == nil {
				t.Fatal("Find accepted an illegal transition")
			}
			if !IsCode(err, CodeIllegalTransition) {
				t.Fatalf("code = %v, want ILLEGAL_TRANSITION", err)
			}
			var ferr *Error
			if !errors.As(err, &ferr) || ferr.Reason != tc.reason {
				t.Fatalf("reason = %v, want %s", err, tc.reason)
			}
			if ferr.Retryable() {
				t.Error("an illegal transition must not be reported as retryable")
			}
		})
	}
}

func TestFindErrorListsAvailableTriggers(t *testing.T) {
	// The message should help a caller correct the request rather than guess.
	m := MustNew(valid())

	_, err := m.Find(sOpen, "levitate")
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"hold", "finish", "cancel"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not offer the available trigger %q", err, want)
		}
	}
}

func TestCreationLookup(t *testing.T) {
	m := MustNew(valid())

	tr, err := m.Creation("create")
	if err != nil {
		t.Fatalf("Creation returned %v", err)
	}
	if !tr.IsCreation() || tr.To != sNew {
		t.Fatalf("Creation returned %+v", tr)
	}
	if _, err := m.Creation("summon"); !IsCode(err, CodeIllegalTransition) {
		t.Fatalf("unknown creation trigger returned %v", err)
	}
}

func TestCheckActor(t *testing.T) {
	m := MustNew(valid())
	tr, err := m.Find(sOpen, "hold")
	if err != nil {
		t.Fatalf("Find returned %v", err)
	}

	if err := CheckActor(tr, ActorReviewer); err != nil {
		t.Errorf("permitted actor was rejected: %v", err)
	}

	err = CheckActor(tr, ActorHolder)
	if !IsCode(err, CodeForbidden) {
		t.Fatalf("forbidden actor returned %v, want FORBIDDEN", err)
	}
	if !strings.Contains(err.Error(), "REVIEWER") {
		t.Errorf("error %q does not say which actor kinds are permitted", err)
	}
}

func TestCanTransitionAndTriggersFrom(t *testing.T) {
	m := MustNew(valid())

	if !m.CanTransition(sOpen, sHeld) {
		t.Error("CanTransition(OPEN, HELD) = false")
	}
	if m.CanTransition(sNew, sHeld) {
		t.Error("CanTransition(NEW, HELD) = true, but no such transition exists")
	}

	got := strings.Join(m.TriggersFrom(sHeld), ",")
	if got != "cancel,finish,release" {
		t.Errorf("TriggersFrom(HELD) = %q", got)
	}
}

func TestErrorCodeRetryability(t *testing.T) {
	// Only a version conflict is worth retrying unchanged; treating an illegal
	// transition as retryable would turn a client bug into a retry storm.
	if !CodeConflict.Retryable() {
		t.Error("CONFLICT should be retryable")
	}
	for _, c := range []Code{CodeIllegalTransition, CodePreconditionFailed, CodeForbidden, CodeNotFound} {
		if c.Retryable() {
			t.Errorf("%s should not be retryable", c)
		}
	}

	if _, ok := CodeOf(errors.New("plain")); ok {
		t.Error("CodeOf reported a code for a non-kernel error")
	}
	wrapped := &Error{Code: CodeConflict, Message: "m", Err: errors.New("inner")}
	if got, _ := CodeOf(wrapped); got != CodeConflict {
		t.Errorf("CodeOf = %v", got)
	}
	if !errors.Is(wrapped, wrapped.Err) && wrapped.Unwrap() == nil {
		t.Error("Error should unwrap to its cause")
	}
}

func TestStatesAreCopiedNotAliased(t *testing.T) {
	// A caller mutating the returned slice must not be able to corrupt the
	// machine, which is shared by every request.
	m := MustNew(valid())

	states := m.States()
	states[0] = "TAMPERED"

	if m.States()[0] == "TAMPERED" {
		t.Fatal("States() exposed the machine's internal slice")
	}

	transitions := m.Transitions()
	transitions[0].To = "TAMPERED"
	if m.Transitions()[0].To == "TAMPERED" {
		t.Fatal("Transitions() exposed the machine's internal slice")
	}
}

func TestBindingRendersStableSQL(t *testing.T) {
	b := Binding{
		Aggregate: "probe",
		Table:     "probes",
		Column:    "state",
		States:    []string{"DONE", "HELD", "NEW", "OPEN", "VOID"},
	}

	if got, want := b.ConstraintName(), "probes_state_known"; got != want {
		t.Errorf("ConstraintName() = %q, want %q", got, want)
	}
	want := "state IN ('DONE', 'HELD', 'NEW', 'OPEN', 'VOID')"
	if got := b.CheckExpr(); got != want {
		t.Errorf("CheckExpr() = %q, want %q", got, want)
	}
	if !strings.Contains(b.ConstraintDDL(), "ALTER TABLE probes ADD CONSTRAINT probes_state_known") {
		t.Errorf("ConstraintDDL() = %q", b.ConstraintDDL())
	}
}

func TestBindingEscapesQuotes(t *testing.T) {
	// State names come from Go constants, but a quote must never be able to
	// terminate the literal early.
	b := Binding{Column: "state", States: []string{"IT'S"}}
	if got, want := b.CheckExpr(), "state IN ('IT''S')"; got != want {
		t.Errorf("CheckExpr() = %q, want %q", got, want)
	}
}

func TestACreationMayLandInATerminalState(t *testing.T) {
	// Some records are born final: a score never computed because a gate
	// failed has nothing left to happen to it. The terminal state is reachable
	// through its creation alone.
	type s string
	const (
		generated s = "GENERATED"
		notScored s = "NOT_SCORED"
		replaced  s = "SUPERSEDED"
	)
	m, err := New(Definition[s]{
		Name: "born_final",
		States: []StateSpec[s]{
			{State: generated, Kind: KindInitial},
			{State: notScored, Kind: KindTerminal},
			{State: replaced, Kind: KindTerminal},
		},
		Transitions: []Transition[s]{
			{Trigger: "generate", To: generated, Actors: []ActorKind{ActorService}, Event: "E", Audit: "A"},
			{Trigger: "not_scored", To: notScored, Actors: []ActorKind{ActorService}, Event: "E", Audit: "A"},
			{Trigger: "supersede", From: []s{generated}, To: replaced, Actors: []ActorKind{ActorService}, Event: "E", Audit: "A"},
		},
	})
	if err != nil {
		t.Fatalf("a machine creating into a terminal state was refused: %v", err)
	}
	if _, err := m.Creation("not_scored"); err != nil {
		t.Fatalf("the terminal creation does not resolve: %v", err)
	}
	if _, err := m.Find(notScored, "supersede"); err == nil {
		t.Fatal("a record created terminal could still be transitioned")
	}
}

// An initial state may loop on itself: the row changes, the state does not, and
// nothing enters it from anywhere else. A provisional identity block reserving
// its subject is one.
func TestAnInitialStateMayLoopOnItself(t *testing.T) {
	def := valid()
	def.Transitions = append(def.Transitions, Transition[st]{
		Trigger: "reserve", From: []st{sNew}, To: sNew,
		Actors: []ActorKind{ActorService}, Event: "Reserved", Audit: "RESERVED",
	})
	m, err := New(def)
	if err != nil {
		t.Fatalf("New returned %v", err)
	}
	if tr, err := m.Find(sNew, "reserve"); err != nil || tr.To != sNew {
		t.Fatalf("Find(NEW, reserve) = %v, %v", tr, err)
	}
}

// An initial state is not returned to from elsewhere — unless the design marks
// it re-enterable: a creation state that is also a resting state, as a
// credential is created ACTIVE and reinstated to ACTIVE.
func TestOnlyAReenterableInitialStateIsReturnedTo(t *testing.T) {
	back := Transition[st]{Trigger: "reopen", From: []st{sOpen}, To: sNew,
		Actors: []ActorKind{ActorService}, Event: "Reopened", Audit: "REOPENED"}
	def := valid()
	def.Transitions = append(def.Transitions, back)
	if _, err := New(def); err == nil || !strings.Contains(err.Error(), "initial states are reached only by creation") {
		t.Fatalf("returning to a plain initial state: %v", err)
	}
	def = valid()
	def.States[0].Reenterable = true
	def.Transitions = append(def.Transitions, back)
	m, err := New(def)
	if err != nil {
		t.Fatalf("returning to a re-enterable initial state: %v", err)
	}
	if tr, err := m.Find(sOpen, "reopen"); err != nil || tr.To != sNew {
		t.Fatalf("Find(OPEN, reopen) = %v, %v", tr, err)
	}
	def = valid()
	def.States[1].Reenterable = true
	if _, err := New(def); err == nil || !strings.Contains(err.Error(), "re-enterable but not initial") {
		t.Fatalf("a re-enterable intermediate state: %v", err)
	}
}
