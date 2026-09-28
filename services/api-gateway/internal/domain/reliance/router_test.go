package reliance

import (
	"testing"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// §8.4's table, row by row: what an issuer's event tells a relier, and what the
// platform does to the link by default. A supersession is the row worth being
// careful about — the issuer replaced a credential, which contradicts nothing
// the relier was told, so the link stands and the relier may ask for a new
// presentation if it wants one.
func TestTheNoticeTableIsTheDesigns(t *testing.T) {
	for _, tc := range []struct {
		event  string
		notice string
		action fsm.Trigger
	}{
		{"CredentialRevoked", NoticeUpstreamRevoked, TriggerSuspend},
		{"CredentialSuspended", NoticeUpstreamSuspended, TriggerSuspend},
		{"CredentialReinstated", NoticeUpstreamReinstated, TriggerReinstate},
		{"CredentialSuperseded", NoticeUpstreamSuperseded, ""},
		// Not a relier's business: it knows the credential's dates already, and
		// an issuance is not about a credential it holds.
		{"CredentialExpired", "", ""},
		{"CredentialIssued", "", ""},
	} {
		notice, action := credentialNotice(tc.event)
		if notice != tc.notice || action != tc.action {
			t.Errorf("%s → %q/%q, want %q/%q", tc.event, notice, action, tc.notice, tc.action)
		}
	}
}

// §8.4's key row: which key withdrawals a relier hears about, and which of the
// credentials a compromised key signed are in question.
func TestOnlyACompromiseConcernsReliers(t *testing.T) {
	for _, reason := range []string{"COMPROMISED"} {
		if !concernsReliers(reason) {
			t.Errorf("%s does not reach the reliers", reason)
		}
	}
	for _, reason := range []string{"ADMINISTRATIVE", "ROTATION", "SUPERSEDED", ""} {
		if concernsReliers(reason) {
			t.Errorf("%s reaches the reliers", reason)
		}
	}

	for _, tc := range []struct {
		receipt, since int64
		class          string
		action         fsm.Trigger
	}{
		// Signed while the key was still the issuer's alone.
		{receipt: 5, since: 10, class: ClassOutsideWindow, action: ""},
		// Signed at, or after, the position the key is compromised from.
		{receipt: 10, since: 10, class: ClassInSuspectWindow, action: TriggerSuspend},
		{receipt: 11, since: 10, class: ClassInSuspectWindow, action: TriggerSuspend},
	} {
		class, action := compromiseWindow(tc.receipt, tc.since)
		if class != tc.class || action != tc.action {
			t.Errorf("receipt %d against %d → %s/%s, want %s/%s", tc.receipt, tc.since, class, action,
				tc.class, tc.action)
		}
	}
}
