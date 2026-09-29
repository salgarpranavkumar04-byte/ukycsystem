package kycchange

import (
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// §D, row by row. The three ends that are not the happy one matter most: a
// change that is not allowed, a re-verification that does not verify, and a
// change that touches no credential each stop somewhere of their own, and none
// of them alters the block.
func TestTheChangeMachineIsTheDesignsTable(t *testing.T) {
	rows := []struct {
		from    State
		trigger fsm.Trigger
		to      State
	}{
		{"", TriggerDetect, StateDetected},
		{StateDetected, TriggerValidate, StateValidationPending},
		{StateValidationPending, TriggerAccept, StateReverificationPend},
		{StateDetected, TriggerReject, StateRejected},
		{StateValidationPending, TriggerReject, StateRejected},
		{StateReverificationPend, TriggerReverified, StateReverificationDone},
		{StateReverificationPend, TriggerReverifyFail, StateReverificationFail},
		{StateReverificationDone, TriggerVersion, StateVersionCreated},
		{StateVersionCreated, TriggerReissue, StateReissuancePending},
		{StateVersionCreated, TriggerNoReissue, StateNoReissuance},
		{StateReissuancePending, TriggerIssued, StateNewCredentialIssued},
		{StateReissuancePending, TriggerReissueFailed, StateReissuanceFailed},
		{StateReissuanceFailed, TriggerRetryReissue, StateReissuancePending},
	}
	assertTable(t, Machine.Triples(), rows, func(r int) (string, string, string) {
		return string(rows[r].from), string(rows[r].trigger), string(rows[r].to)
	}, len(rows))

	// And what it does not allow: a rejected change is not resurrected, and a
	// failed re-verification is not re-entered — either is a new change.
	for _, tc := range []struct {
		from    State
		trigger fsm.Trigger
	}{
		{StateRejected, TriggerValidate},
		{StateRejected, TriggerAccept},
		{StateReverificationFail, TriggerReverified},
		{StateNoReissuance, TriggerReissue},
		{StateNewCredentialIssued, TriggerReissue},
	} {
		if _, ok := Machine.Lookup(string(tc.from), string(tc.trigger)); ok {
			t.Errorf("%s --%s--> is allowed", tc.from, tc.trigger)
		}
	}
}

// §E: the platform's half. Two of its ends are failures an operator has to see
// — the dependents could not be resolved, or nothing could be dispatched — and
// they are terminal so that nothing retries them silently.
func TestThePropagationMachineIsTheDesignsTable(t *testing.T) {
	rows := []struct {
		from    PropagationState
		trigger fsm.Trigger
		to      PropagationState
	}{
		{"", TriggerStartPropagation, PropagationAnalysing},
		{PropagationAnalysing, TriggerIdentify, PropagationIdentified},
		{PropagationAnalysing, TriggerResolutionFailed, PropagationUnresolved},
		{PropagationIdentified, TriggerNotify, PropagationNotifying},
		{PropagationIdentified, TriggerNothingToNotify, PropagationCompleted},
		{PropagationNotifying, TriggerDispatched, PropagationDispatched},
		{PropagationNotifying, TriggerDispatchFailed, PropagationNotifyFailed},
		{PropagationDispatched, TriggerTrack, PropagationTracking},
		{PropagationTracking, TriggerAllAnswered, PropagationCompleted},
		{PropagationTracking, TriggerAckWindowClosed, PropagationTimedOut},
	}
	assertTable(t, PropagationMachine.Triples(), rows, func(r int) (string, string, string) {
		return string(rows[r].from), string(rows[r].trigger), string(rows[r].to)
	}, len(rows))
}

// §F: one dependent's copy of the news. The two rows that matter are the late
// acknowledgement — EXPIRED is not the end of the record — and supersession,
// which can reach a notification from anywhere it has not been answered.
func TestTheNotificationMachineIsTheDesignsTable(t *testing.T) {
	rows := []struct {
		from    NotificationState
		trigger fsm.Trigger
		to      NotificationState
	}{
		{"", TriggerCreateNotification, NotificationPending},
		{NotificationPending, TriggerDispatch, NotificationDispatched},
		{NotificationRetryPending, TriggerDispatch, NotificationDispatched},
		{NotificationPending, TriggerRetryDispatch, NotificationRetryPending},
		{NotificationRetryPending, TriggerDispatchExhausted, NotificationFailed},
		{NotificationDispatched, TriggerFetch, NotificationDelivered},
		{NotificationDispatched, TriggerAcknowledge, NotificationAcknowledged},
		{NotificationDelivered, TriggerAcknowledge, NotificationAcknowledged},
		{NotificationExpired, TriggerAcknowledge, NotificationAcknowledged},
		{NotificationDispatched, TriggerExpireNotification, NotificationExpired},
		{NotificationDelivered, TriggerExpireNotification, NotificationExpired},
		{NotificationPending, TriggerSupersede, NotificationSuperseded},
		{NotificationRetryPending, TriggerSupersede, NotificationSuperseded},
		{NotificationDispatched, TriggerSupersede, NotificationSuperseded},
		{NotificationDelivered, TriggerSupersede, NotificationSuperseded},
		{NotificationExpired, TriggerSupersede, NotificationSuperseded},
	}
	assertTable(t, NotificationMachine.Triples(), rows, func(r int) (string, string, string) {
		return string(rows[r].from), string(rows[r].trigger), string(rows[r].to)
	}, len(rows))

	// §F's self-loop on RETRY_PENDING is not a transition here: a further failed
	// attempt raises the attempt count and pushes the backoff on a row that is
	// already retrying. The kernel reserves re-entry for initial states, and a
	// state that re-enters itself on every attempt would fill the event stream
	// with news of nothing having changed.
	if _, ok := NotificationMachine.Lookup(string(NotificationRetryPending), string(TriggerRetryDispatch)); ok {
		t.Error("a retrying notification re-enters RETRY_PENDING as a transition")
	}

	// An answered notification is answered: nothing supersedes or expires it
	// afterwards, because what the relier said is the record.
	for _, trigger := range []fsm.Trigger{TriggerSupersede, TriggerExpireNotification, TriggerAcknowledge} {
		if _, ok := NotificationMachine.Lookup(string(NotificationAcknowledged), string(trigger)); ok {
			t.Errorf("an acknowledged notification may %s", trigger)
		}
	}
}

// Who may move what. The relier fetches and acknowledges its own notifications
// and nothing else; the router creates, dispatches and supersedes; a holder or
// an issuer moves none of it.
func TestOnlyTheRightActorsMoveAChange(t *testing.T) {
	allowed := func(m fsm.Erased, trigger fsm.Trigger, actor fsm.ActorKind) bool {
		for _, tr := range m.Triples() {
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
	// Fetching and acknowledging are the relier's alone. Nobody acknowledges on
	// a relier's behalf: the outcome is the relier's statement about its own
	// customer, and a service that could make it could forge the record.
	for _, trigger := range []fsm.Trigger{TriggerFetch, TriggerAcknowledge} {
		if !allowed(NotificationMachine, trigger, fsm.ActorRelier) {
			t.Errorf("a relier cannot %s", trigger)
		}
		for _, tr := range NotificationMachine.Triples() {
			if tr.Trigger == string(trigger) && len(tr.Actors) != 1 {
				t.Errorf("%s admits %v, not the relier alone", trigger, tr.Actors)
			}
		}
	}
	for _, trigger := range []fsm.Trigger{TriggerCreateNotification, TriggerDispatch, TriggerSupersede,
		TriggerExpireNotification} {
		if allowed(NotificationMachine, trigger, fsm.ActorRelier) {
			t.Errorf("a relier may %s", trigger)
		}
	}
	// The issuer's change is the issuer's; the propagation is nobody's but the
	// platform's.
	for _, actor := range []fsm.ActorKind{fsm.ActorIssuer, fsm.ActorInstitution, fsm.ActorRelier, fsm.ActorHolder} {
		for _, tr := range PropagationMachine.Triples() {
			for _, kind := range tr.Actors {
				if kind == string(actor) {
					t.Errorf("%s may %s a propagation", actor, tr.Trigger)
				}
			}
		}
	}
	if !allowed(Machine, TriggerDetect, fsm.ActorInstitution) {
		t.Error("an institution cannot record a change to its own customer")
	}
	if allowed(Machine, TriggerIssued, fsm.ActorInstitution) {
		t.Error("an institution declares its own hand-off")
	}
}

// assertTable compares a machine's declared transitions with the design's rows,
// both ways round: every row present, and nothing present that is not a row.
func assertTable[T any](t *testing.T, triples []fsm.Triple, rows []T, at func(int) (string, string, string), n int) {
	t.Helper()
	key := func(from, trigger, to string) string { return from + " --" + trigger + "--> " + to }
	want := map[string]bool{}
	for i := 0; i < n; i++ {
		want[key(at(i))] = true
	}
	for _, tr := range triples {
		if k := key(tr.From, tr.Trigger, tr.To); !want[k] {
			t.Errorf("the machine allows %s, which the design does not", k)
		} else {
			delete(want, k)
		}
	}
	for k := range want {
		t.Errorf("the machine is missing %s", k)
	}
}
