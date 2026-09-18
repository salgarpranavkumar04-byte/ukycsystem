package api_test

import (
	"encoding/base64"
	"strconv"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/kernel/audit"
)

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return b
}

func parseTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("parse time %q: %v", s, err)
	}
	return v
}

func jsonNumber(f float64) string { return strconv.FormatInt(int64(f), 10) }

// linkFrom rebuilds a verifiable chain link from the API's record view.
func linkFrom(t *testing.T, tenantID string, m map[string]any) audit.Link {
	t.Helper()
	str := func(k string) string { s, _ := m[k].(string); return s }
	strs := func(k string) []string {
		var out []string
		for _, v := range m[k].([]any) {
			out = append(out, v.(string))
		}
		return out
	}
	return audit.Link{
		Seq: int64(m["seq"].(float64)), PrevHash: unb64(t, str("prev_hash")), RecordHash: unb64(t, str("record_hash")),
		Record: audit.Record{
			TenantID: tenantID, AuditID: str("audit_id"), EventID: str("event_id"), AuditType: str("audit_type"),
			ActorType: str("actor_type"), ActorID: str("actor_id"), TargetType: str("target_type"), TargetID: str("target_id"),
			Outcome: audit.Outcome(str("outcome")), ReasonCodes: strs("reason_codes"), PolicyVersion: str("policy_version"),
			ModelVersions: strs("model_versions"), ThresholdsVersion: str("thresholds_version"), RequestID: str("request_id"),
			CorrelationID: str("correlation_id"), PayloadHMAC: unb64(t, str("payload_hmac")),
			AuditKeyVersion: int(m["audit_key_version"].(float64)), OccurredAt: parseTime(t, str("occurred_at")),
		},
	}
}
