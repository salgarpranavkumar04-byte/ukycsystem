// Package audittest reads a tenant's audit chain back from the database so
// tests in any package can verify it.
package audittest

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/audit"
)

// Querier is the database access the reader needs.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// ReadChain reads a tenant's audit records as verifiable links, in order.
func ReadChain(t testing.TB, q Querier, tenantID uuid.UUID) []audit.Link {
	t.Helper()

	rows, err := q.Query(context.Background(), `
		SELECT seq, audit_id, event_id, audit_type, actor_type, actor_id,
		       target_type, target_id, outcome, reason_codes, policy_version,
		       model_versions, thresholds_version, request_id, correlation_id,
		       payload_hmac, audit_key_version, prev_hash, record_hash, occurred_at
		  FROM audit_records WHERE tenant_id = $1 ORDER BY seq`, tenantID)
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
			t.Fatalf("scan audit record: %v", err)
		}
		l.PrevHash, l.RecordHash = prevHash, recordHash
		l.Record = audit.Record{
			TenantID: tenantID.String(), AuditID: auditID.String(), AuditType: auditType,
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
		t.Fatalf("iterate audit records: %v", err)
	}
	return links
}

// VerifyTenant recomputes a tenant's whole chain from genesis.
func VerifyTenant(t testing.TB, q Querier, tenantID uuid.UUID) error {
	t.Helper()
	return audit.VerifyChain(audit.Genesis(), ReadChain(t, q, tenantID))
}
