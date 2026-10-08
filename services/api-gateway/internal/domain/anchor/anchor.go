// Package anchor recognises a person across institutions without telling any
// institution who else knows them (Phase 2B, ADR-029).
//
// An anchor is uKYC-internal. It is reached only through a resolution index —
// a keyed hash of an identifier inside a government-signed document that passed
// verification — and it is never returned: institutions see their own block,
// and a reuse sees a credential, never an anchor id.
package anchor

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/digest"
)

// IndexSubject is the index type of a government source's subject identifier.
const IndexSubject = "SOURCE_SUBJECT"

// Querier reads and writes inside a caller's transaction or pool.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Index is the resolution index of a government subject identifier: one
// platform-wide keyed hash, unlike the per-institution lookup index, because
// recognising the same person at two institutions is the point.
func Index(keys *digest.Keyring, subject string) ([]byte, int, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return nil, 0, errors.New("anchor: a resolution needs a subject identifier")
	}
	return keys.HMAC(digest.PurposeIndex, []byte("ukyc/resolution/v1|"+IndexSubject+"|"+subject))
}

// LinkIn attaches a block to the anchor of its subject, creating the anchor the
// first time the subject is seen. It runs in the caller's unit, so a block and
// its anchor link commit together.
func LinkIn(ctx context.Context, tx pgx.Tx, keys *digest.Keyring, blockID uuid.UUID, subject string) (uuid.UUID, error) {
	idx, version, err := Index(keys, subject)
	if err != nil {
		return uuid.Nil, err
	}
	candidate := uuid.Must(uuid.NewV7())
	if _, err := tx.Exec(ctx, `INSERT INTO identity_anchors (anchor_id) VALUES ($1)`, candidate); err != nil {
		return uuid.Nil, fmt.Errorf("anchor: create: %w", err)
	}
	var anchorID uuid.UUID
	// The index is the primary key, so two units recognising the same person at
	// once settle on one anchor; the loser's candidate stays unreferenced.
	if _, err := tx.Exec(ctx, `
		INSERT INTO anchor_resolution_keys (resolution_index, anchor_id, index_type, key_version)
		VALUES ($1, $2, $3, $4) ON CONFLICT (resolution_index) DO NOTHING`, idx, candidate, IndexSubject, version); err != nil {
		return uuid.Nil, fmt.Errorf("anchor: index: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT anchor_id FROM anchor_resolution_keys WHERE resolution_index = $1`, idx).
		Scan(&anchorID); err != nil {
		return uuid.Nil, fmt.Errorf("anchor: read the index: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE identity_blocks SET anchor_id = $1 WHERE block_id = $2 AND anchor_id IS NULL`,
		anchorID, blockID); err != nil {
		return uuid.Nil, fmt.Errorf("anchor: link the block: %w", err)
	}
	return anchorID, nil
}

// Resolve is the anchor of a subject, if uKYC has recognised them.
func Resolve(ctx context.Context, db Querier, keys *digest.Keyring, subject string) (uuid.UUID, bool, error) {
	idx, _, err := Index(keys, subject)
	if err != nil {
		return uuid.Nil, false, err
	}
	var id uuid.UUID
	err = db.QueryRow(ctx, `SELECT anchor_id FROM anchor_resolution_keys WHERE resolution_index = $1`, idx).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("anchor: resolve: %w", err)
	}
	return id, true, nil
}
