package credential

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Reads for the issuer's API. Every read is scoped to the tenant: another
// tenant's job or credential reads as absent.

// Reader is what the reads need.
type Reader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// JobView is an issuance job as its issuer reads it.
type JobView struct {
	ID, SessionID, BlockID uuid.UUID
	BlockVersion           int
	PolicyVersion          string
	State                  JobState
	CredentialID           *uuid.UUID
	FailureReason          *string
	Attempts               int
	CreatedAt, UpdatedAt   time.Time
}

// LoadJob reads one of a tenant's issuance jobs.
func LoadJob(ctx context.Context, db Reader, tenantID, jobID uuid.UUID) (JobView, error) {
	var (
		v     JobView
		state string
	)
	err := db.QueryRow(ctx, `
		SELECT issuance_job_id, session_id, block_id, block_version, policy_version, state,
		       CASE WHEN state = 'COMPLETED' THEN credential_id END, failure_reason, attempts, created_at, updated_at
		  FROM issuance_jobs WHERE issuance_job_id = $1 AND tenant_id = $2`, jobID, tenantID).Scan(
		&v.ID, &v.SessionID, &v.BlockID, &v.BlockVersion, &v.PolicyVersion, &state, &v.CredentialID, &v.FailureReason,
		&v.Attempts, &v.CreatedAt, &v.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return JobView{}, fsm.NotFound("issuance job %s does not exist", jobID)
	}
	if err != nil {
		return JobView{}, fmt.Errorf("credential: read issuance job: %w", err)
	}
	v.State = JobState(state)
	return v, nil
}

// View is a credential as its issuer reads it: the portable credential — its
// signed bytes, signature and receipt — and the issuer's own record.
type View struct {
	ID, LineageID, IssuanceJobID, BlockID, SessionID, DecisionID uuid.UUID
	Supersedes                                                   *uuid.UUID
	State                                                        State
	SignedBytes, Signature, Digest                               []byte
	Receipt                                                      StoredReceipt
	KeyID, StatusListID, PolicyVersion                           string
	StatusIndex, BlockVersion                                    int
	ValidUntil, IssuedAt                                         time.Time
}

// Load reads one of a tenant's credentials.
func Load(ctx context.Context, db Reader, tenantID, credentialID uuid.UUID) (View, error) {
	var (
		v     View
		state string
	)
	err := db.QueryRow(ctx, `
		SELECT credential_id, lineage_id, issuance_job_id, block_id, session_id, decision_id, supersedes, state,
		       signed_bytes, signature, credential_digest, receipt, key_id, status_list_id, policy_version, status_index,
		       block_version, valid_until, issued_at
		  FROM credentials WHERE credential_id = $1 AND tenant_id = $2`, credentialID, tenantID).Scan(
		&v.ID, &v.LineageID, &v.IssuanceJobID, &v.BlockID, &v.SessionID, &v.DecisionID, &v.Supersedes, &state,
		&v.SignedBytes, &v.Signature, &v.Digest, &v.Receipt, &v.KeyID, &v.StatusListID, &v.PolicyVersion, &v.StatusIndex,
		&v.BlockVersion, &v.ValidUntil, &v.IssuedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return View{}, fsm.NotFound("credential %s does not exist", credentialID)
	}
	if err != nil {
		return View{}, fmt.Errorf("credential: read credential: %w", err)
	}
	v.State = State(state)
	return v, nil
}
