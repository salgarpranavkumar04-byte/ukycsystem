package identityblock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DuplicateKind classifies what a session ran into when it tried to claim a
// person another block already holds (§7.2, "Subject reservation"). It is a
// reason code, so it travels on the duplicate finding and the decision, and a
// reviewer sees which case it is.
//
// Phase 1A sends every kind to manual review. Phase 1B routes a suspected
// change to the KYC change flow and an unchanged existing identity to reuse
// (docs/phase-1/18-kyc-change-propagation.md §C.2).
type DuplicateKind string

const (
	// DuplicateConcurrent: another session for the same person, still in
	// flight, holds the reservation.
	DuplicateConcurrent DuplicateKind = "DUPLICATE_CONCURRENT_ONBOARDING"
	// DuplicateExisting: the institution already holds an operational block
	// for this person, with the same claims.
	DuplicateExisting DuplicateKind = "DUPLICATE_EXISTING_IDENTITY"
	// DuplicateChanged: the institution holds an operational block for this
	// person whose claims differ — possibly a legitimate KYC change, which is
	// a CDD refresh of that block, not a second onboarding.
	DuplicateChanged DuplicateKind = "DUPLICATE_KYC_CHANGE_SUSPECTED"
	// DuplicatePriorEnded: a closed, revoked or archived block still holds the
	// person until its retention ends and it is purged.
	DuplicatePriorEnded DuplicateKind = "DUPLICATE_PRIOR_RELATIONSHIP_ENDED"
)

// Conflict is the block that holds a person, and what kind of duplicate that is.
type Conflict struct {
	Kind   DuplicateKind
	Holder uuid.UUID
}

// ReserveRequest claims a person for a provisional block.
type ReserveRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	BlockID       uuid.UUID
	Lookup        LookupSubject
	// Claims classify a conflict: the same claims as the holder's current
	// version is an existing identity, different ones a suspected change.
	Claims    Claims
	CommandID string
}

// Reserve claims a person for a provisional block by giving it the
// institution's lookup index for them. The unique index on (institution,
// lookup index) makes the claim atomic: of any number of sessions reserving the
// same person at once, exactly one succeeds.
//
// It returns nil when the block holds the person — just now, or already — and
// a Conflict when another block does. A block that is no longer provisional
// holds its person already, so reserving it again is a no-op.
func (b *Blocks) Reserve(ctx context.Context, req ReserveRequest) (*Conflict, error) {
	if req.CommandID == "" {
		return nil, errors.New("identityblock: a reservation needs a command id")
	}
	index, indexVersion, err := LookupIndex(b.digests, req.InstitutionID, req.Lookup)
	if err != nil {
		return nil, err
	}

	// A holder that ends between the refusal and the lookup below has released
	// the person; trying again then succeeds. Two passes cover it, and a third
	// means something keeps taking the person, which is a conflict.
	for range 3 {
		held, err := b.holds(ctx, req.TenantID, req.BlockID, index)
		if err != nil || held {
			return nil, err
		}
		_, err = applier.Apply(ctx, b.app, applier.Change[State]{
			Machine: Machine, Table: "identity_blocks", IDColumn: "block_id",
			ID: req.BlockID, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Columns: map[string]any{"lookup_index": index, "lookup_index_key_version": indexVersion},
			Guard:   unreserved(req.BlockID),
			Command: applier.Command{Trigger: TriggerReserve, Actor: b.service(), CommandID: req.CommandID},
		})
		if err == nil {
			return nil, nil
		}
		if !isUnique(err, "identity_blocks_lookup_unique") {
			return nil, err
		}
		conflict, err := b.classify(ctx, req, index)
		if err != nil || conflict != nil {
			return conflict, err
		}
	}
	return &Conflict{Kind: DuplicateConcurrent}, nil
}

// holds reports whether the block already holds this person's index.
func (b *Blocks) holds(ctx context.Context, tenantID, blockID uuid.UUID, index []byte) (bool, error) {
	var (
		current []byte
		state   string
	)
	err := b.db.QueryRow(ctx, `SELECT lookup_index, state FROM identity_blocks WHERE block_id = $1 AND tenant_id = $2`,
		blockID, tenantID).Scan(&current, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, fsm.NotFound("identity block %s does not exist", blockID)
	}
	if err != nil {
		return false, fmt.Errorf("identityblock: read reservation: %w", err)
	}
	return current != nil && string(current) == string(index), nil
}

// unreserved refuses to overwrite a different person's reservation: a block
// is created for one person, and replacing its index would silently release
// the first.
func unreserved(blockID uuid.UUID) applier.Guard[State] {
	return func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
		var current []byte
		if err := tx.QueryRow(ctx, `SELECT lookup_index FROM identity_blocks WHERE block_id = $1`, blockID).Scan(&current); err != nil {
			return fmt.Errorf("identityblock: read reservation: %w", err)
		}
		if current != nil {
			return fsm.PreconditionFailed(ReasonDuplicateBlock, "block %s already holds a different subject", blockID)
		}
		return nil
	}
}

// classify names the block that holds a person, or returns nil when none
// does any more.
func (b *Blocks) classify(ctx context.Context, req ReserveRequest, index []byte) (*Conflict, error) {
	var (
		holder     uuid.UUID
		state      string
		raw        []byte
		keyVersion *int
	)
	err := b.db.QueryRow(ctx, `
		SELECT b.block_id, b.state, v.claim_fingerprints, v.fingerprint_key_version
		  FROM identity_blocks b
		  LEFT JOIN identity_block_versions v ON v.block_id = b.block_id AND v.version_no = b.current_version_no
		 WHERE b.institution_id = $1 AND b.lookup_index = $2`, req.InstitutionID, index).Scan(&holder, &state, &raw, &keyVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("identityblock: read the holding block: %w", err)
	}

	c := &Conflict{Holder: holder}
	switch State(state) {
	case StateProvisional:
		c.Kind = DuplicateConcurrent
	case StateActive, StateSuspended:
		previous := Fingerprints{Values: map[string]string{}}
		if raw != nil {
			if err := json.Unmarshal(raw, &previous.Values); err != nil {
				return nil, fmt.Errorf("identityblock: decode fingerprints: %w", err)
			}
			previous.KeyVersion = *keyVersion
		}
		next, err := Fingerprint(b.digests, req.InstitutionID, req.Claims)
		if err != nil {
			return nil, err
		}
		c.Kind = DuplicateExisting
		if changed, _ := Diff(previous, next); len(changed) > 0 {
			c.Kind = DuplicateChanged
		}
	default:
		c.Kind = DuplicatePriorEnded
	}
	return c, nil
}

// ClassifyExisting names another block that holds this person, for a check that
// must not reserve: a CDD refresh already holds its own block, and finds a
// duplicate only in a different one.
func (b *Blocks) ClassifyExisting(ctx context.Context, req ReserveRequest) (*Conflict, error) {
	index, _, err := LookupIndex(b.digests, req.InstitutionID, req.Lookup)
	if err != nil {
		return nil, err
	}
	c, err := b.classify(ctx, req, index)
	if err != nil || c == nil || c.Holder == req.BlockID {
		return nil, err
	}
	return c, nil
}
