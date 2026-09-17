package verification_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/kernel/audit"
)

// readChain reads a tenant's audit records back as verifiable links.
func readChain(t *testing.T, f *fixture) []audit.Link {
	t.Helper()

	rows, err := f.pool.Query(context.Background(), `
		SELECT seq, audit_id, event_id, audit_type, actor_type, actor_id,
		       target_type, target_id, outcome, reason_codes, policy_version,
		       model_versions, thresholds_version, request_id, correlation_id,
		       payload_hmac, audit_key_version, prev_hash, record_hash, occurred_at
		  FROM audit_records WHERE tenant_id = $1 ORDER BY seq`, f.tenantID)
	if err != nil {
		t.Fatalf("read audit records: %v", err)
	}
	defer rows.Close()

	deref := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}

	var links []audit.Link
	for rows.Next() {
		var (
			l                                 audit.Link
			auditID                           uuid.UUID
			eventID                           *uuid.UUID
			targetType, targetID              *string
			policyVersion, thresholdsVersion  *string
			requestID, correlationID          *string
			reasonCodes, modelVersions        []string
			outcome                           string
			occurredAt                        time.Time
			auditType, actorType, actorID     string
			payloadHMAC, prevHash, recordHash []byte
			auditKeyVersion                   int
		)
		if err := rows.Scan(&l.Seq, &auditID, &eventID, &auditType, &actorType, &actorID,
			&targetType, &targetID, &outcome, &reasonCodes, &policyVersion,
			&modelVersions, &thresholdsVersion, &requestID, &correlationID,
			&payloadHMAC, &auditKeyVersion, &prevHash, &recordHash, &occurredAt); err != nil {
			t.Fatalf("scan: %v", err)
		}
		l.PrevHash, l.RecordHash = prevHash, recordHash
		l.Record = audit.Record{
			TenantID: f.tenantID.String(), AuditID: auditID.String(), AuditType: auditType,
			ActorType: actorType, ActorID: actorID, Outcome: audit.Outcome(outcome),
			ReasonCodes: reasonCodes, ModelVersions: modelVersions, PayloadHMAC: payloadHMAC,
			AuditKeyVersion: auditKeyVersion, OccurredAt: occurredAt,
			TargetType: deref(targetType), TargetID: deref(targetID),
			PolicyVersion: deref(policyVersion), ThresholdsVersion: deref(thresholdsVersion),
			RequestID: deref(requestID), CorrelationID: deref(correlationID),
		}
		if eventID != nil {
			l.Record.EventID = eventID.String()
		}
		links = append(links, l)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate: %v", err)
	}
	return links
}

// verifyTenantChain recomputes a fixture tenant's audit chain.
func verifyTenantChain(t *testing.T, f *fixture) error {
	t.Helper()
	return audit.VerifyChain(audit.Genesis(), readChain(t, f))
}
