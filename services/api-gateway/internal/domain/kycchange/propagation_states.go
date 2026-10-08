package kycchange

import "ukyc/services/api-gateway/internal/kernel/fsm"

// The platform's half (§E and §F): which institutions relied on what changed,
// what each was told, and whether they said they had acted on it.
//
// Both records live in the platform's tenant. The issuer has no window on
// either: it learns neither who was told nor how many there were.

// PropagationState is one change's progress through its dependents (§E).
type PropagationState string

// Propagation states.
const (
	PropagationAnalysing    PropagationState = "IMPACT_ANALYSIS"
	PropagationUnresolved   PropagationState = "DEPENDENCY_RESOLUTION_FAILED"
	PropagationIdentified   PropagationState = "DEPENDENCIES_IDENTIFIED"
	PropagationNotifying    PropagationState = "NOTIFICATION_PENDING"
	PropagationNotifyFailed PropagationState = "NOTIFICATION_FAILED"
	PropagationDispatched   PropagationState = "NOTIFICATIONS_DISPATCHED"
	PropagationTracking     PropagationState = "ACKNOWLEDGEMENT_TRACKING"
	PropagationTimedOut     PropagationState = "ACKNOWLEDGEMENT_TIMEOUT"
	PropagationCompleted    PropagationState = "PROPAGATION_COMPLETED"
)

// Propagation triggers.
const (
	TriggerStartPropagation fsm.Trigger = "start_propagation"
	TriggerIdentify         fsm.Trigger = "identify_dependents"
	TriggerResolutionFailed fsm.Trigger = "resolution_failed"
	TriggerNotify           fsm.Trigger = "create_notifications"
	TriggerNothingToNotify  fsm.Trigger = "no_eligible_dependents"
	TriggerDispatched       fsm.Trigger = "notifications_dispatched"
	TriggerDispatchFailed   fsm.Trigger = "notifications_failed"
	TriggerTrack            fsm.Trigger = "track_acknowledgements"
	TriggerAllAnswered      fsm.Trigger = "all_dependents_final"
	TriggerAckWindowClosed  fsm.Trigger = "acknowledgement_window_closed"
)

// The classes a propagation carries (§E). A reissue is news about a successor;
// the other three are news about what may still be relied on.
const (
	ClassReissued      = "REISSUED"
	ClassRevocation    = "REVOCATION"
	ClassSuspension    = "SUSPENSION"
	ClassReinstatement = "REINSTATEMENT"
)

var (
	router  = []fsm.ActorKind{fsm.ActorService}
	sweeper = []fsm.ActorKind{fsm.ActorService}
)

// PropagationMachine implements §E.
var PropagationMachine = fsm.MustNew(fsm.Definition[PropagationState]{
	Name: "change_propagation",
	Doc:  "docs/phase-1/18-kyc-change-propagation.md §E",
	States: []fsm.StateSpec[PropagationState]{
		{State: PropagationAnalysing, Kind: fsm.KindInitial, Doc: "Resolving the lineage's dependents through the router mapping"},
		{State: PropagationUnresolved, Kind: fsm.KindTerminal, Doc: "Resolution failed after its retries; an operator re-runs"},
		{State: PropagationIdentified, Kind: fsm.KindIntermediate, Doc: "Every dependent considered, and its eligibility recorded"},
		{State: PropagationNotifying, Kind: fsm.KindIntermediate, Doc: "Notifications created for the eligible"},
		{State: PropagationNotifyFailed, Kind: fsm.KindTerminal, Doc: "Every notification failed to dispatch"},
		{State: PropagationDispatched, Kind: fsm.KindIntermediate, Doc: "Each notification dispatched, failed or superseded, and at least one dispatched"},
		{State: PropagationTracking, Kind: fsm.KindIntermediate, Doc: "Waiting for acknowledgements until ack_due_at"},
		{State: PropagationTimedOut, Kind: fsm.KindTerminal, Doc: "The window closed with dependents unanswered; they are reported as stale"},
		{State: PropagationCompleted, Kind: fsm.KindTerminal, Doc: "Every eligible dependent reached a final state, or there were none"},
	},
	Transitions: []fsm.Transition[PropagationState]{
		{Trigger: TriggerStartPropagation, To: PropagationAnalysing, Actors: router,
			Event: "ChangePropagationStarted", Audit: "CHANGE_PROPAGATION_STARTED",
			Doc: "The router consumes the issuer's event; one propagation per source event."},
		{Trigger: TriggerIdentify, From: []PropagationState{PropagationAnalysing}, To: PropagationIdentified, Actors: router,
			Event: "DependenciesIdentified", Audit: "CHANGE_DEPENDENCIES_IDENTIFIED",
			Doc: "One row per link considered, eligible or not, with the reason."},
		{Trigger: TriggerResolutionFailed, From: []PropagationState{PropagationAnalysing}, To: PropagationUnresolved,
			Actors: router, Event: "ChangePropagationFailed", Audit: "CHANGE_PROPAGATION_FAILED"},
		{Trigger: TriggerNotify, From: []PropagationState{PropagationIdentified}, To: PropagationNotifying, Actors: router,
			Event: "ChangeNotificationsCreated", Audit: "CHANGE_NOTIFICATIONS_CREATED"},
		{Trigger: TriggerNothingToNotify, From: []PropagationState{PropagationIdentified}, To: PropagationCompleted,
			Actors: router, Event: "ChangePropagationCompleted", Audit: "CHANGE_PROPAGATION_COMPLETED"},
		{Trigger: TriggerDispatched, From: []PropagationState{PropagationNotifying}, To: PropagationDispatched, Actors: router,
			Event: "ChangeNotificationsDispatched", Audit: "CHANGE_NOTIFICATIONS_DISPATCHED"},
		{Trigger: TriggerDispatchFailed, From: []PropagationState{PropagationNotifying}, To: PropagationNotifyFailed,
			Actors: router, Event: "ChangePropagationFailed", Audit: "CHANGE_PROPAGATION_FAILED"},
		{Trigger: TriggerTrack, From: []PropagationState{PropagationDispatched}, To: PropagationTracking, Actors: router,
			Event: "AcknowledgementTrackingStarted", Audit: "CHANGE_ACK_TRACKING_STARTED"},
		{Trigger: TriggerAllAnswered, From: []PropagationState{PropagationTracking}, To: PropagationCompleted, Actors: router,
			Event: "ChangePropagationCompleted", Audit: "CHANGE_PROPAGATION_COMPLETED"},
		{Trigger: TriggerAckWindowClosed, From: []PropagationState{PropagationTracking}, To: PropagationTimedOut,
			Actors: sweeper, Event: "ChangePropagationTimedOut", Audit: "CHANGE_PROPAGATION_TIMED_OUT"},
	},
})

// NotificationState is one dependent's copy of the news (§F).
type NotificationState string

// Notification states.
const (
	NotificationPending      NotificationState = "PENDING"
	NotificationRetryPending NotificationState = "RETRY_PENDING"
	NotificationDispatched   NotificationState = "DISPATCHED"
	NotificationDelivered    NotificationState = "DELIVERED"
	NotificationAcknowledged NotificationState = "ACKNOWLEDGED"
	NotificationExpired      NotificationState = "EXPIRED"
	NotificationFailed       NotificationState = "FAILED"
	NotificationSuperseded   NotificationState = "SUPERSEDED"
)

// Notification triggers.
const (
	TriggerCreateNotification fsm.Trigger = "create_notification"
	TriggerDispatch           fsm.Trigger = "dispatch_notification"
	TriggerRetryDispatch      fsm.Trigger = "schedule_retry"
	TriggerDispatchExhausted  fsm.Trigger = "dispatch_exhausted"
	TriggerFetch              fsm.Trigger = "fetch_notification"
	TriggerAcknowledge        fsm.Trigger = "acknowledge_notification"
	TriggerExpireNotification fsm.Trigger = "expire_notification"
	TriggerSupersede          fsm.Trigger = "supersede_notification"
)

// The outcomes a relier may acknowledge with (§F). REJECTED_INVALID is the one
// that says the credential itself did not check out, and it raises an alert
// rather than being filed away.
const (
	OutcomeApplied           = "APPLIED"
	OutcomeSupersededLocally = "SUPERSEDED_LOCALLY"
	OutcomeStoppedReliance   = "STOPPED_RELIANCE"
	OutcomeDeclinedByPolicy  = "DECLINED_BY_POLICY"
	OutcomeRejectedInvalid   = "REJECTED_INVALID"
)

// Outcomes lists them in the order the design gives.
var Outcomes = []string{OutcomeApplied, OutcomeSupersededLocally, OutcomeStoppedReliance,
	OutcomeDeclinedByPolicy, OutcomeRejectedInvalid}

var relier = []fsm.ActorKind{fsm.ActorRelier}

// NotificationMachine implements §F. A notification that was superseded by a
// newer change, or that expired unanswered, is still a record of what the
// relier was told and when.
var NotificationMachine = fsm.MustNew(fsm.Definition[NotificationState]{
	Name: "change_notification",
	Doc:  "docs/phase-1/18-kyc-change-propagation.md §F",
	States: []fsm.StateSpec[NotificationState]{
		{State: NotificationPending, Kind: fsm.KindInitial, Doc: "Created; not yet in the relier's inbox"},
		// A further failed attempt is a counter and a backoff on this row, not a
		// transition: the kernel reserves re-entry for initial states, and
		// §F's self-loop says only "it may fail again", which `attempts` and
		// `available_at` already record.
		{State: NotificationRetryPending, Kind: fsm.KindIntermediate, Doc: "Dispatch failed; retrying with backoff"},
		{State: NotificationDispatched, Kind: fsm.KindIntermediate, Doc: "In the relier's inbox"},
		{State: NotificationDelivered, Kind: fsm.KindIntermediate, Doc: "The relier has fetched it"},
		{State: NotificationAcknowledged, Kind: fsm.KindTerminal, Doc: "The relier confirmed an outcome"},
		{State: NotificationExpired, Kind: fsm.KindIntermediate, Doc: "The window closed; a late acknowledgement is still accepted"},
		{State: NotificationFailed, Kind: fsm.KindTerminal, Doc: "Dispatch exhausted, or the relier's tenant ended"},
		{State: NotificationSuperseded, Kind: fsm.KindTerminal, Doc: "A newer propagation for the lineage reached this dependent first"},
	},
	Transitions: []fsm.Transition[NotificationState]{
		{Trigger: TriggerCreateNotification, To: NotificationPending, Actors: router,
			Event: "ChangeNotificationCreated", Audit: "CHANGE_NOTIFICATION_CREATED"},
		{Trigger: TriggerDispatch, From: []NotificationState{NotificationPending, NotificationRetryPending},
			To: NotificationDispatched, Actors: router,
			Event: "ChangeNotificationDispatched", Audit: "CHANGE_NOTIFICATION_DISPATCHED"},
		{Trigger: TriggerRetryDispatch, From: []NotificationState{NotificationPending}, To: NotificationRetryPending,
			Actors: router, Event: "ChangeNotificationRetryScheduled", Audit: "CHANGE_NOTIFICATION_RETRY"},
		{Trigger: TriggerDispatchExhausted, From: []NotificationState{NotificationRetryPending}, To: NotificationFailed,
			Actors: router, Event: "ChangeNotificationFailed", Audit: "CHANGE_NOTIFICATION_FAILED"},
		{Trigger: TriggerFetch, From: []NotificationState{NotificationDispatched}, To: NotificationDelivered,
			Actors: relier, Event: "ChangeNotificationDelivered", Audit: "CHANGE_NOTIFICATION_DELIVERED"},
		{Trigger: TriggerAcknowledge,
			From: []NotificationState{NotificationDispatched, NotificationDelivered, NotificationExpired},
			To:   NotificationAcknowledged, Actors: relier,
			Event: "ChangeNotificationAcknowledged", Audit: "CHANGE_NOTIFICATION_ACKNOWLEDGED",
			Doc: "Late is still accepted: EXPIRED is not the end of the record."},
		{Trigger: TriggerExpireNotification,
			From: []NotificationState{NotificationDispatched, NotificationDelivered}, To: NotificationExpired,
			Actors: sweeper, Event: "ChangeNotificationExpired", Audit: "CHANGE_NOTIFICATION_EXPIRED"},
		{Trigger: TriggerSupersede,
			From: []NotificationState{NotificationPending, NotificationRetryPending, NotificationDispatched,
				NotificationDelivered, NotificationExpired},
			To: NotificationSuperseded, Actors: router,
			Event: "ChangeNotificationSuperseded", Audit: "CHANGE_NOTIFICATION_SUPERSEDED"},
	},
})

func init() {
	fsm.Register("change_propagations", "state", PropagationMachine)
	fsm.Register("change_notifications", "state", NotificationMachine)
}
