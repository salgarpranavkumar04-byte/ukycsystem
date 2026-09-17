package scoring

import "ukyc/services/api-gateway/internal/kernel/fsm"

// State is the ScoreResult lifecycle, persisted in score_results.state. It is
// the result's status, plus SUPERSEDED once a re-score replaces it.
type State string

const (
	StateGenerated  State = State(StatusGenerated)
	StateNotScored  State = State(StatusNotScored)
	StateErrored    State = State(StatusErrored)
	StateSuperseded State = "SUPERSEDED"
)

// Triggers.
const (
	TriggerGenerated fsm.Trigger = "record_generated"
	TriggerNotScored fsm.Trigger = "record_not_scored"
	TriggerErrored   fsm.Trigger = "record_errored"
	TriggerSupersede fsm.Trigger = "supersede_score"
)

// Machine implements docs/phase-1/10-state-machines.md §30.18.
//
// A result is created directly in the state that describes it. NOT_SCORED is
// born terminal: a score never computed because a gate failed has nothing left
// to happen to it. GENERATED and ERRORED can later be superseded by a re-score
// during manual review; neither is ever edited in place.
var Machine = fsm.MustNew(fsm.Definition[State]{
	Name: "score_result",
	Doc:  "docs/phase-1/10-state-machines.md §30.18",
	States: []fsm.StateSpec[State]{
		{State: StateGenerated, Kind: fsm.KindInitial, Doc: "The engine produced a score"},
		{State: StateErrored, Kind: fsm.KindInitial, Doc: "Contract violation or engine failure"},
		{State: StateNotScored, Kind: fsm.KindTerminal, Doc: "A hard gate failed; the engine was not called"},
		{State: StateSuperseded, Kind: fsm.KindTerminal, Doc: "Replaced by a re-score during manual review"},
	},
	Transitions: []fsm.Transition[State]{
		{
			Trigger: TriggerGenerated, To: StateGenerated,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ScoreGenerated", Audit: "SCORE_GENERATED",
		},
		{
			Trigger: TriggerErrored, To: StateErrored,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ScoreErrored", Audit: "SCORE_ERRORED",
		},
		{
			Trigger: TriggerNotScored, To: StateNotScored,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ScoreNotComputed", Audit: "SCORE_NOT_SCORED",
		},
		{
			Trigger: TriggerSupersede, From: []State{StateGenerated, StateErrored}, To: StateSuperseded,
			Actors: []fsm.ActorKind{fsm.ActorService},
			Event:  "ScoreSuperseded", Audit: "SCORE_SUPERSEDED",
		},
	},
})

func init() {
	fsm.Register("score_results", "state", Machine)
}
