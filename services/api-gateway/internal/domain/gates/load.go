package gates

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// identityTypes are the document types whose signature, integrity and expiry
// are gated. A utility bill proves an address, not an identity, and is judged
// by policy rather than by a gate.
var identityTypes = []string{"PAN", "PASSPORT", "DRIVING_LICENCE", "VOTER_ID", "AADHAAR_DERIVED"}

// Querier reads from the database, inside or outside a transaction.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Load builds a session's gate input from the database.
//
// The decision time is the database's now(), not this process's clock, so
// freshness is judged against the same clock that wrote valid_until (§30.0
// rule 6). Run it inside the transaction that records the decision, and the
// evidence the gates saw is exactly the evidence the decision rests on.
func Load(ctx context.Context, q Querier, tenantID, sessionID uuid.UUID, env string) (Input, error) {
	in := Input{Env: env}

	err := q.QueryRow(ctx, `SELECT session_type, now() FROM verification_sessions WHERE session_id = $1 AND tenant_id = $2`,
		sessionID, tenantID).Scan(&in.SessionType, &in.At)
	if errors.Is(err, pgx.ErrNoRows) {
		return Input{}, fsm.NotFound("session %s does not exist", sessionID)
	}
	if err != nil {
		return Input{}, fmt.Errorf("gates: load session: %w", err)
	}

	rows, err := q.Query(ctx, `
		SELECT e.evidence_id, e.evidence_type, e.context, e.result, e.reason_codes,
		       e.provider_class, e.valid_until, coalesce(k.subject_ref, ''), e.capture_id
		  FROM evidence e
		  LEFT JOIN verification_checks k ON k.check_id = e.check_id
		 WHERE e.session_id = $1 AND e.tenant_id = $2 AND e.state = 'ACTIVE'
		 ORDER BY e.evidence_id`, sessionID, tenantID)
	if err != nil {
		return Input{}, fmt.Errorf("gates: load evidence: %w", err)
	}
	for rows.Next() {
		var (
			e           Evidence
			typ, result string
			class       string
			validUntil  time.Time
		)
		if err := rows.Scan(&e.ID, &typ, &e.Context, &result, &e.ReasonCodes, &class, &validUntil, &e.SubjectRef, &e.CaptureID); err != nil {
			rows.Close()
			return Input{}, fmt.Errorf("gates: scan evidence: %w", err)
		}
		e.Type, e.Result = verification.EvidenceType(typ), verification.Result(result)
		e.ProviderClass, e.ValidUntil = verification.ProviderClass(class), validUntil
		in.Evidence = append(in.Evidence, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Input{}, err
	}

	docs, err := q.Query(ctx, `
		SELECT ovd_id FROM ovd_records
		 WHERE session_id = $1 AND tenant_id = $2
		   AND document_type = ANY($3)
		   AND state NOT IN ('DISCARDED', 'SUPERSEDED')
		 ORDER BY ovd_id`, sessionID, tenantID, identityTypes)
	if err != nil {
		return Input{}, fmt.Errorf("gates: load identity documents: %w", err)
	}
	defer docs.Close()
	for docs.Next() {
		var id uuid.UUID
		if err := docs.Scan(&id); err != nil {
			return Input{}, err
		}
		in.IdentityDocuments = append(in.IdentityDocuments, id.String())
	}
	return in, docs.Err()
}
