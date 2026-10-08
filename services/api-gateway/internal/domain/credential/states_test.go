package credential

import (
	"fmt"
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The design tables, restated by hand so the test fails when code and design
// disagree (10 §30.12, §30.13).
var wantJob = map[string]JobState{
	"—/request":                  JobRequested,
	"REQUESTED/assemble":         JobPayloadAssembled,
	"PAYLOAD_ASSEMBLED/dispatch": JobSignaturePending,
	"SIGNATURE_PENDING/signed":   JobReceiptPending,
	"RECEIPT_PENDING/complete":   JobCompleted,
	"REQUESTED/fail":             JobFailed,
	"PAYLOAD_ASSEMBLED/fail":     JobFailed,
	"SIGNATURE_PENDING/fail":     JobFailed,
	"RECEIPT_PENDING/fail":       JobFailed,
	"REQUESTED/cancel":           JobCancelled,
	"PAYLOAD_ASSEMBLED/cancel":   JobCancelled,
}

var wantCredential = map[string]State{
	"—/issue":             StateActive,
	"ACTIVE/suspend":      StateSuspended,
	"SUSPENDED/reinstate": StateActive,
	"ACTIVE/revoke":       StateRevoked,
	"SUSPENDED/revoke":    StateRevoked,
	"SUPERSEDED/revoke":   StateRevoked,
	"EXPIRED/revoke":      StateRevoked,
	"ACTIVE/supersede":    StateSuperseded,
	"SUSPENDED/supersede": StateSuperseded,
	"ACTIVE/expire":       StateExpired,
	"SUSPENDED/expire":    StateExpired,
}

func legal[S ~string](m *fsm.Machine[S]) map[string]S {
	out := map[string]S{}
	for _, tr := range m.Transitions() {
		if tr.IsCreation() {
			out["—/"+string(tr.Trigger)] = tr.To
			continue
		}
		for _, from := range tr.From {
			out[fmt.Sprintf("%s/%s", from, tr.Trigger)] = tr.To
		}
	}
	return out
}

func matches[S ~string](t *testing.T, name string, m *fsm.Machine[S], want map[string]S, triggers []fsm.Trigger, illegal int) {
	t.Helper()
	got := legal(m)
	for k, to := range want {
		if got[k] != to {
			t.Errorf("%s: %s leads to %q, want %q", name, k, got[k], to)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s: machine declares %s, which the design does not", name, k)
		}
	}
	var checked int
	for _, s := range m.States() {
		for _, tr := range triggers {
			if _, ok := got[fmt.Sprintf("%s/%s", s, tr)]; ok {
				continue
			}
			checked++
			if _, err := m.Find(s, tr); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
				t.Errorf("%s: Find(%s, %s) = %v, want ILLEGAL_TRANSITION", name, s, tr, err)
			}
		}
	}
	if checked != illegal {
		t.Errorf("%s: checked %d illegal pairs, want %d", name, checked, illegal)
	}
}

func TestTheIssuanceJobMachineIsTheDesign(t *testing.T) {
	triggers := []fsm.Trigger{TriggerRequest, TriggerAssemble, TriggerDispatch, TriggerSigned, TriggerComplete, TriggerFail, TriggerCancel}
	// 7 states × 7 triggers, of which 10 are legal from a state.
	matches(t, "issuance_job", JobMachine, wantJob, triggers, 39)
	for _, s := range []JobState{JobCompleted, JobFailed, JobCancelled} {
		if !JobMachine.IsTerminal(s) {
			t.Errorf("%s should be terminal", s)
		}
	}
}

func TestTheCredentialMachineIsTheDesign(t *testing.T) {
	triggers := []fsm.Trigger{TriggerIssue, TriggerSuspend, TriggerReinstate, TriggerRevoke, TriggerSupersede, TriggerExpire}
	// 5 states × 6 triggers, of which 10 are legal from a state.
	matches(t, "credential", Machine, wantCredential, triggers, 20)
	if !Machine.IsTerminal(StateRevoked) {
		t.Error("REVOKED should be terminal")
	}
}

// Signing is where a job becomes irreversible: nothing already sent to the
// agent can be cancelled, and nobody but the issuance service moves a job on.
func TestAJobCannotBeCancelledOnceSent(t *testing.T) {
	for _, s := range []JobState{JobSignaturePending, JobReceiptPending} {
		if _, err := JobMachine.Find(s, TriggerCancel); err == nil {
			t.Errorf("a job in %s was cancellable", s)
		}
	}
	for _, trig := range []fsm.Trigger{TriggerAssemble, TriggerDispatch, TriggerSigned, TriggerComplete, TriggerFail} {
		for _, tr := range JobMachine.Transitions() {
			if tr.Trigger != trig {
				continue
			}
			if err := fsm.CheckActor(tr, fsm.ActorIssuer); err == nil {
				t.Errorf("an issuer may %s a job", trig)
			}
		}
	}
}
