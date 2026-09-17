package policy

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is a Decision's lifecycle, persisted in decisions.state.
type State string

const (
	StateFinal      State = "FINAL"
	StateSuperseded State = "SUPERSEDED"
)

// Triggers.
const (
	TriggerRecord    fsm.Trigger = "record_decision"
	TriggerSupersede fsm.Trigger = "supersede_decision"
)

// Machine implements docs/phase-1/10-state-machines.md §30.19.
//
// A decision is recorded once and never edited. Only a MANUAL_REVIEW decision
// can be superseded — by a reviewer's resolution or by a re-score — and that is
// enforced by the store's guard and by a database constraint, because a
// superseded VERIFIED or REJECTED would be a reversed outcome with no review.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "decision",
	Doc:  "docs/phase-1/10-state-machines.md §30.19",
	States: []fsm.StateSpec[State]{
		{State: StateFinal, Kind: fsm.KindInitial, Doc: "The recorded outcome"},
		{State: StateSuperseded, Kind: fsm.KindTerminal, Doc: "Replaced by a review resolution or a re-score decision"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerRecord, To: StateFinal,
			Actors: []fsm.ActorKind{fsm.ActorService, fsm.ActorReviewer},
			Event:  "DecisionRecorded", Audit: "DECISION_RECORDED",
		},
		{
			Trigger: TriggerSupersede, From: []State{StateFinal}, To: StateSuperseded,
			Actors: []fsm.ActorKind{fsm.ActorService, fsm.ActorReviewer},
			Event:  "DecisionSuperseded", Audit: "DECISION_SUPERSEDED",
		},
	},
})

func init() {
	fsm.Register("decisions", "state", Machine)
}
