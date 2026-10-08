package identityblock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Block is a block's metadata: never a claim value.
type Block struct {
	BlockID              uuid.UUID
	InstitutionID        uuid.UUID
	SubjectReference     string
	State                State
	CurrentVersionNo     int
	CreatedFromSessionID uuid.UUID
	LookupIndex          []byte
	CDDDueAt             *time.Time
	CDDRiskCategory      *RiskCategory
	SuspensionID         *uuid.UUID
	LifecycleReason      *string
	RetentionUntil       *time.Time
	ClaimNames           []string
	MaterialChange       bool
	ChangedClaimNames    []string
}

// Load reads a block and its current version's metadata.
func Load(ctx context.Context, db DB, tenantID, blockID uuid.UUID) (Block, error) {
	var (
		b     Block
		state string
		risk  *string
	)
	err := db.QueryRow(ctx, `
		SELECT b.block_id, b.institution_id, b.subject_reference, b.state, b.current_version_no,
		       b.created_from_session_id, b.lookup_index, b.cdd_due_at, b.cdd_risk_category, b.suspension_id,
		       b.lifecycle_reason, b.retention_until,
		       coalesce(v.claim_names, '{}'), coalesce(v.material_change, false), coalesce(v.changed_claim_names, '{}')
		  FROM identity_blocks b
		  LEFT JOIN identity_block_versions v ON v.block_id = b.block_id AND v.version_no = b.current_version_no
		 WHERE b.block_id = $1 AND b.tenant_id = $2`, blockID, tenantID).Scan(
		&b.BlockID, &b.InstitutionID, &b.SubjectReference, &state, &b.CurrentVersionNo,
		&b.CreatedFromSessionID, &b.LookupIndex, &b.CDDDueAt, &risk, &b.SuspensionID,
		&b.LifecycleReason, &b.RetentionUntil, &b.ClaimNames, &b.MaterialChange, &b.ChangedClaimNames)
	if errors.Is(err, pgx.ErrNoRows) {
		return Block{}, fsm.NotFound("identity block %s does not exist", blockID)
	}
	if err != nil {
		return Block{}, fmt.Errorf("identityblock: load block: %w", err)
	}
	b.State = State(state)
	if risk != nil {
		r := RiskCategory(*risk)
		b.CDDRiskCategory = &r
	}
	return b, nil
}

// ReadClaims decrypts one version's claims under an explicit purpose of use.
// Every attempt, allowed or refused, is on the tenant's audit chain.
func (b *Blocks) ReadClaims(ctx context.Context, tenantID, blockID uuid.UUID, versionNo int, authz keyprovider.DecryptAuthorization) (Claims, error) {
	var (
		mode string
		inst uuid.UUID
	)
	switch err := b.db.QueryRow(ctx, `
		SELECT custody_mode, institution_id FROM identity_block_versions
		 WHERE block_id = $1 AND version_no = $2 AND tenant_id = $3`, blockID, versionNo, tenantID).Scan(&mode, &inst); {
	case errors.Is(err, pgx.ErrNoRows):
		return Claims{}, fsm.NotFound("identity block %s has no version %d", blockID, versionNo)
	case err != nil:
		return Claims{}, fmt.Errorf("identityblock: load version: %w", err)
	case mode == CustodyInstitution || b.shredded(ctx, inst, blockID, versionNo):
		return b.claimsFromInstitution(ctx, inst, blockID, versionNo)
	}
	var (
		institutionID uuid.UUID
		sealedBytes   []byte
		wrapped       keyprovider.WrappedDEK
		purpose       string
	)
	err := b.db.QueryRow(ctx, `
		SELECT v.institution_id, v.claims_ct,
		       w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
		  FROM identity_block_versions v JOIN wrapped_deks w ON w.dek_id = v.claims_dek_id
		 WHERE v.block_id = $1 AND v.version_no = $2 AND v.tenant_id = $3`, blockID, versionNo, tenantID).
		Scan(&institutionID, &sealedBytes, &wrapped.DEKID, &wrapped.OwnerInstitutionID, &purpose,
			&wrapped.KEKID, &wrapped.KEKVersion, &wrapped.WrapNonce, &wrapped.WrappedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Claims{}, fsm.NotFound("identity block %s has no version %d", blockID, versionNo)
	}
	if err != nil {
		return Claims{}, fmt.Errorf("identityblock: load version: %w", err)
	}
	wrapped.Purpose = keyprovider.KEKPurpose(purpose)

	authz.TenantID = tenantID.String()
	authz.ObjectType = objectType
	authz.ObjectID = fmt.Sprintf("%s:%d", blockID, versionNo)

	dek, err := b.keys.UnwrapDEK(ctx, wrapped, authz)
	if err != nil {
		return Claims{}, err
	}
	defer zero(dek)

	sealed, err := envelope.Decode(sealedBytes)
	if err != nil {
		return Claims{}, err
	}
	plaintext, err := envelope.Open(dek, claimsAAD(tenantID, institutionID, blockID, versionNo, wrapped.DEKID), sealed)
	if err != nil {
		return Claims{}, fmt.Errorf("identityblock: decrypt claims: %w", err)
	}
	var claims Claims
	if err := json.Unmarshal(plaintext, &claims); err != nil {
		return Claims{}, fmt.Errorf("identityblock: decode claims: %w", err)
	}
	return claims, nil
}

// FindDuplicate reports whether the institution already holds a block for a
// subject, for the duplicate check that runs before a decision.
func (b *Blocks) FindDuplicate(ctx context.Context, institutionID uuid.UUID, s LookupSubject) (uuid.UUID, bool, error) {
	index, _, err := LookupIndex(b.digests, institutionID, s)
	if err != nil {
		return uuid.Nil, false, err
	}
	var id uuid.UUID
	err = b.db.QueryRow(ctx, `
		SELECT block_id FROM identity_blocks WHERE institution_id = $1 AND lookup_index = $2`, institutionID, index).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("identityblock: look up duplicate: %w", err)
	}
	return id, true, nil
}
