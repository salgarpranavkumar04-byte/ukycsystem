package credential

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/institution"
)

// MigrationDB is what moving legacy credentials needs of uKYC's database.
type MigrationDB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// MigrationReport counts one run of MigrateLegacy.
type MigrationReport struct {
	Imported, AlreadyMoved, Failed, ShredEligible int
}

// MigrateLegacy moves an institution's PLATFORM_LEGACY credentials into its
// own node (Phase 2B): export each from uKYC's database, check its bytes
// against the digest uKYC recorded, import it, read it back from the node and
// check again, then hold it for grace. The legacy row is never changed — it
// stays readable through and after the grace period. A credential whose grace
// is over is marked SHRED_ELIGIBLE; destroying the legacy copy is a separate,
// governed decision. Running it again resumes: moved credentials are skipped.
func MigrateLegacy(ctx context.Context, db MigrationDB, store institution.Store, institutionID uuid.UUID,
	grace time.Duration) (MigrationReport, error) {
	var r MigrationReport
	tag, err := db.Exec(ctx, `UPDATE custody_migrations SET state = 'SHRED_ELIGIBLE'
		WHERE institution_id = $1 AND object_kind = 'credential' AND state = 'GRACE' AND grace_until <= now()`, institutionID)
	if err != nil {
		return r, err
	}
	r.ShredEligible = int(tag.RowsAffected())
	rows, err := db.Query(ctx, `
		SELECT c.credential_id, c.signed_bytes, c.signature, c.key_id, c.credential_digest, c.receipt,
		       m.state IN ('GRACE', 'SHRED_ELIGIBLE')
		  FROM credentials c
		  LEFT JOIN custody_migrations m ON m.institution_id = c.institution_id AND m.object_kind = 'credential'
		       AND m.object_id = c.credential_id::text
		 WHERE c.institution_id = $1 AND c.custody_mode = 'PLATFORM_LEGACY'
		 ORDER BY c.issued_at`, institutionID)
	if err != nil {
		return r, err
	}
	type legacy struct {
		id      uuid.UUID
		held    HeldCredential
		digest  []byte
		receipt []byte
		moved   *bool
	}
	var all []legacy
	for rows.Next() {
		var l legacy
		if err := rows.Scan(&l.id, &l.held.SignedBytes, &l.held.Signature, &l.held.KeyID, &l.digest, &l.receipt,
			&l.moved); err != nil {
			rows.Close()
			return r, err
		}
		all = append(all, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return r, err
	}
	for _, l := range all {
		if l.moved != nil && *l.moved {
			r.AlreadyMoved++
			continue
		}
		if err := migrateOne(ctx, db, store, institutionID, l.id, l.held, l.digest, l.receipt, grace); err != nil {
			r.Failed++
			_, _ = db.Exec(ctx, `
				INSERT INTO custody_migrations (institution_id, object_kind, object_id, source_digest, state, last_error)
				VALUES ($1, 'credential', $2, $3, 'FAILED', $4)
				ON CONFLICT (institution_id, object_kind, object_id) DO UPDATE SET state = 'FAILED', last_error = $4`,
				institutionID, l.id.String(), l.digest, err.Error())
			continue
		}
		r.Imported++
	}
	return r, nil
}

func migrateOne(ctx context.Context, db MigrationDB, store institution.Store, inst, id uuid.UUID, held HeldCredential,
	recorded, receipt []byte, grace time.Duration) error {
	mark := func(state string) error {
		_, err := db.Exec(ctx, `
			INSERT INTO custody_migrations (institution_id, object_kind, object_id, source_digest, state)
			VALUES ($1, 'credential', $2, $3, $4)
			ON CONFLICT (institution_id, object_kind, object_id) DO UPDATE SET state = $4, last_error = NULL`,
			inst, id.String(), recorded, state)
		return err
	}
	// Export.
	if err := mark("EXPORTED"); err != nil {
		return err
	}
	sum := sha256.Sum256(held.SignedBytes)
	if !bytes.Equal(sum[:], recorded) {
		return fmt.Errorf("the legacy bytes do not match the recorded digest")
	}
	if len(receipt) > 0 {
		if err := json.Unmarshal(receipt, &held.Receipt); err != nil {
			return fmt.Errorf("the legacy receipt: %w", err)
		}
	}
	if err := mark("VERIFIED"); err != nil {
		return err
	}
	// Import, and read back what the node holds.
	raw, err := json.Marshal(held)
	if err != nil {
		return err
	}
	if err := store.Put(ctx, inst, institution.KindCredential, id.String(), raw); err != nil {
		return fmt.Errorf("import: %w", err)
	}
	back, err := store.Get(ctx, inst, institution.KindCredential, id.String())
	if err != nil {
		return fmt.Errorf("read back: %w", err)
	}
	var got HeldCredential
	if err := json.Unmarshal(back, &got); err != nil {
		return fmt.Errorf("read back: %w", err)
	}
	if sum := sha256.Sum256(got.SignedBytes); !bytes.Equal(sum[:], recorded) {
		return fmt.Errorf("the node's copy does not match the recorded digest")
	}
	if err := mark("IMPORTED"); err != nil {
		return err
	}
	_, err = db.Exec(ctx, `UPDATE custody_migrations SET state = 'GRACE', grace_until = now() + $4::interval
		WHERE institution_id = $1 AND object_kind = $2 AND object_id = $3`,
		inst, "credential", id.String(), fmt.Sprintf("%d seconds", int64(grace.Seconds())))
	return err
}
