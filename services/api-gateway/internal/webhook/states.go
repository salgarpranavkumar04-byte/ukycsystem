package webhook

import "ukyc/services/api-gateway/internal/kernel/fsm"

// An endpoint's life (P2.3).
//
// This is a machine, and a delivery is not. An endpoint is an institution's own
// configuration decision — it registered a URL, and later somebody disabled it
// with a reason — and that is a fact an operator or an auditor will need to
// account for, so it writes its transition, its event and its audit record in
// one transaction like every other aggregate here.
//
// A delivery is attempts, backoff and a dead letter: the same shape as the
// outbox, which has no machine. Giving it one would write an event and an audit
// record per retry — noise about the platform's own plumbing rather than a fact
// about an institution.

// EndpointState is a webhook endpoint's state.
type EndpointState string

// Endpoint states.
const (
	EndpointActive   EndpointState = "ACTIVE"
	EndpointDisabled EndpointState = "DISABLED"
)

// Triggers.
const (
	TriggerRegister fsm.Trigger = "register_endpoint"
	TriggerDisable  fsm.Trigger = "disable_endpoint"
)

// EndpointMachine is §30.24.
var EndpointMachine = fsm.MustNew(fsm.Definition[EndpointState]{
	Name: "webhook_endpoint",
	Doc:  "docs/phase-1/10-state-machines.md §30.24 (webhook endpoints, P2.3)",
	States: []fsm.StateSpec[EndpointState]{
		{State: EndpointActive, Kind: fsm.KindInitial, Doc: "Notifications are offered to it"},
		{State: EndpointDisabled, Kind: fsm.KindTerminal,
			Doc: "No longer offered. The row stays: what an institution was told, and when it " +
				"stopped being told, is part of reconstructing an incident"},
	},
	Transitions: []fsm.Transition[EndpointState]{
		{Trigger: TriggerRegister, To: EndpointActive,
			Actors: []fsm.ActorKind{fsm.ActorInstitution},
			Event:  "WebhookEndpointRegistered", Audit: "WEBHOOK_ENDPOINT_REGISTERED"},
		{Trigger: TriggerDisable, From: []EndpointState{EndpointActive}, To: EndpointDisabled,
			Actors: []fsm.ActorKind{fsm.ActorInstitution, fsm.ActorService},
			Event:  "WebhookEndpointDisabled", Audit: "WEBHOOK_ENDPOINT_DISABLED",
			Doc: "By the institution, or by the platform when an endpoint has stopped answering."},
	},
})

func init() {
	fsm.Register("webhook_endpoints", "state", EndpointMachine)
}
