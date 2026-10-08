// Package custodymigration moves an institution's PLATFORM_LEGACY records into
// its own node (Phase 2B step 12): credentials, document claims, the
// government-signed documents themselves, and identity block claims.
//
// It runs in uKYC's core because that is where the legacy data keys are: each
// record is decrypted once, under the CUSTODY_MIGRATION purpose of use on the
// institution's own audit chain, imported into the institution's node, read
// back and compared, and held for a grace period. Nothing here changes or
// deletes a legacy row; the legacy copy stays readable throughout. Destroying
// it after grace is a separate, governed decision.
package custodymigration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/institution"
)

// DB is uKYC's database.
type DB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Migrator moves legacy records.
type Migrator struct {
	db        DB
	store     institution.Store
	records   *ovd.Records
	materials *ovd.Materials
	blocks    *identityblock.Blocks
	actorID   string
}

// New builds the migrator. actorID is the platform service identity the
// decryptions are recorded under.
func New(db DB, store institution.Store, records *ovd.Records, materials *ovd.Materials, blocks *identityblock.Blocks,
	actorID string) (*Migrator, error) {
	if db == nil || store == nil || records == nil || materials == nil || blocks == nil || actorID == "" {
		return nil, errors.New("custodymigration: the migrator needs a database, institution stores, records, " +
			"materials, blocks and a service identity")
	}
	return &Migrator{db: db, store: store, records: records, materials: materials, blocks: blocks, actorID: actorID}, nil
}

// Report counts one run.
type Report struct {
	Credentials     credential.MigrationReport
	DocumentClaims  int
	SourceDocuments int
	BlockVersions   int
	AlreadyMoved    int
	Failed          int
	ShredEligible   int
}

// Object kinds as custody_migrations names them.
const (
	objectDocumentClaims = "document_claims"
	objectSourceDocument = "source_document"
	objectBlockClaims    = "block_claims"
)

// Run moves every legacy record of one institution that has not been moved,
// and marks those whose grace is over. Running it again resumes.
func (m *Migrator) Run(ctx context.Context, tenantID, institutionID uuid.UUID, grace time.Duration) (Report, error) {
	var r Report
	var err error
	if r.Credentials, err = credential.MigrateLegacy(ctx, m.db, m.store, institutionID, grace); err != nil {
		return r, err
	}
	tag, err := m.db.Exec(ctx, `UPDATE custody_migrations SET state = 'SHRED_ELIGIBLE'
		WHERE institution_id = $1 AND object_kind <> 'credential' AND state = 'GRACE' AND grace_until <= now()`, institutionID)
	if err != nil {
		return r, err
	}
	r.ShredEligible = int(tag.RowsAffected())
	authz := keyprovider.DecryptAuthorization{Principal: m.actorID, PrincipalKind: keyprovider.KindService,
		InstitutionID: institutionID.String(), PurposeOfUse: keyprovider.UseCustodyMigration, BasisRef: "custody_migration"}

	// Documents: their normalised claims, and the government-signed document
	// itself while its material is still kept.
	docs, err := m.pending(ctx, institutionID, objectDocumentClaims, `
		SELECT o.ovd_id::text, o.material_id, o.source_document_digest FROM ovd_records o
		 WHERE o.institution_id = $1 AND o.tenant_id = $2 AND o.custody_mode = 'PLATFORM_LEGACY'`, tenantID)
	if err != nil {
		return r, err
	}
	for _, d := range docs {
		id := uuid.MustParse(d.id)
		claims, err := m.records.ReadClaims(ctx, tenantID, id, authz)
		if err == nil {
			var plain []byte
			if plain, err = canonjson.Marshal(claims); err == nil {
				sum := sha256.Sum256(plain)
				err = m.move(ctx, institutionID, institution.KindDocumentClaims, objectDocumentClaims, d.id, plain, sum[:], grace)
			}
		}
		if m.count(ctx, institutionID, objectDocumentClaims, d.id, sum256(d.id), err, &r.DocumentClaims, &r.Failed) != nil {
			continue
		}
		if d.material == nil || d.digest == nil {
			continue
		}
		wire, err := m.materials.ReadAll(ctx, tenantID, *d.material, authz)
		if errors.Is(err, ovd.ErrPurged) {
			continue // the material's retention ended before the move: nothing left to move
		}
		if err == nil {
			// The document's digest is what uKYC recorded when it verified it;
			// the bytes moved must be those bytes.
			if sum := sha256.Sum256(institution.SignedBytesOf(wire)); !bytes.Equal(sum[:], d.digest) {
				err = errors.New("the legacy document does not match its recorded digest")
			} else {
				err = m.move(ctx, institutionID, institution.KindSourceDocument, objectSourceDocument, d.id, wire, d.digest, grace)
			}
		}
		_ = m.count(ctx, institutionID, objectSourceDocument, d.id, d.digest, err, &r.SourceDocuments, &r.Failed)
	}

	// Identity block versions: their claims.
	versions, err := m.pending(ctx, institutionID, objectBlockClaims, `
		SELECT v.block_id::text || ':' || v.version_no, NULL::uuid, NULL::bytea FROM identity_block_versions v
		 WHERE v.institution_id = $1 AND v.tenant_id = $2 AND v.custody_mode = 'PLATFORM_LEGACY'`, tenantID)
	if err != nil {
		return r, err
	}
	for _, v := range versions {
		var versionNo int
		blockPart, versionPart, _ := strings.Cut(v.id, ":")
		blockID, err := uuid.Parse(blockPart)
		if err == nil {
			versionNo, err = strconv.Atoi(versionPart)
		}
		if err == nil {
			var claims identityblock.Claims
			if claims, err = m.blocks.ReadClaims(ctx, tenantID, blockID, versionNo, authz); err == nil {
				var plain []byte
				if plain, err = canonjson.Marshal(claims); err == nil {
					sum := sha256.Sum256(plain)
					err = m.move(ctx, institutionID, institution.KindBlockClaims, objectBlockClaims, v.id, plain, sum[:], grace)
				}
			}
		}
		_ = m.count(ctx, institutionID, objectBlockClaims, v.id, sum256(v.id), err, &r.BlockVersions, &r.Failed)
	}
	var moved int
	if err := m.db.QueryRow(ctx, `SELECT count(*) FROM custody_migrations WHERE institution_id = $1
		AND state IN ('GRACE', 'SHRED_ELIGIBLE') AND object_kind <> 'credential'`, institutionID).Scan(&moved); err != nil {
		return r, err
	}
	r.AlreadyMoved = moved - r.DocumentClaims - r.SourceDocuments - r.BlockVersions
	return r, nil
}

type legacyRow struct {
	id       string
	material *uuid.UUID
	digest   []byte
}

// pending reads the legacy rows of one kind not yet moved.
func (m *Migrator) pending(ctx context.Context, institutionID uuid.UUID, kind, query string, tenantID uuid.UUID) ([]legacyRow, error) {
	rows, err := m.db.Query(ctx, query, institutionID, tenantID)
	if err != nil {
		return nil, fmt.Errorf("custodymigration: read legacy %s: %w", kind, err)
	}
	var all []legacyRow
	for rows.Next() {
		var l legacyRow
		if err := rows.Scan(&l.id, &l.material, &l.digest); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []legacyRow
	for _, l := range all {
		var moved bool
		if err := m.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM custody_migrations WHERE institution_id = $1
			AND object_kind = $2 AND object_id = $3 AND state IN ('GRACE', 'SHRED_ELIGIBLE'))`,
			institutionID, kind, l.id).Scan(&moved); err != nil {
			return nil, err
		}
		if !moved {
			out = append(out, l)
		}
	}
	return out, nil
}

// move imports one object, reads it back and compares, and starts its grace.
func (m *Migrator) move(ctx context.Context, inst uuid.UUID, kind institution.Kind, objectKind, id string, value,
	digest []byte, grace time.Duration) error {
	mark := func(state string) error {
		_, err := m.db.Exec(ctx, `
			INSERT INTO custody_migrations (institution_id, object_kind, object_id, source_digest, state)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (institution_id, object_kind, object_id) DO UPDATE SET state = $5, last_error = NULL`,
			inst, objectKind, id, digest, state)
		return err
	}
	if err := mark("VERIFIED"); err != nil {
		return err
	}
	if err := m.store.Put(ctx, inst, kind, id, value); err != nil {
		return fmt.Errorf("import: %w", err)
	}
	back, err := m.store.Get(ctx, inst, kind, id)
	if err != nil {
		return fmt.Errorf("read back: %w", err)
	}
	if !bytes.Equal(back, value) {
		return errors.New("the node's copy differs from the legacy record")
	}
	if err := mark("IMPORTED"); err != nil {
		return err
	}
	_, err = m.db.Exec(ctx, `UPDATE custody_migrations SET state = 'GRACE', grace_until = now() + $4::interval
		WHERE institution_id = $1 AND object_kind = $2 AND object_id = $3`,
		inst, objectKind, id, fmt.Sprintf("%d seconds", int64(grace.Seconds())))
	return err
}

// count records a failure, or counts a success.
func (m *Migrator) count(ctx context.Context, inst uuid.UUID, objectKind, id string, digest []byte, err error,
	ok, failed *int) error {
	if err == nil {
		*ok++
		return nil
	}
	*failed++
	_, _ = m.db.Exec(ctx, `
		INSERT INTO custody_migrations (institution_id, object_kind, object_id, source_digest, state, last_error)
		VALUES ($1, $2, $3, $4, 'FAILED', $5)
		ON CONFLICT (institution_id, object_kind, object_id) DO UPDATE SET state = 'FAILED', last_error = $5`,
		inst, objectKind, id, digest, err.Error())
	return err
}

func sum256(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

// Sweep runs every requested migration whose institution's node is up, and
// returns how many records it moved.
func (m *Migrator) Sweep(ctx context.Context) (int, error) {
	rows, err := m.db.Query(ctx, `
		SELECT institution_id, tenant_id, extract(epoch FROM legacy_migration_grace)::bigint FROM institution_runtimes
		 WHERE legacy_migration_requested_at IS NOT NULL AND state IN ('SERVICES_READY', 'ACTIVE')`)
	if err != nil {
		return 0, err
	}
	type request struct {
		inst, tenant uuid.UUID
		grace        int64
	}
	var all []request
	for rows.Next() {
		var r request
		if err := rows.Scan(&r.inst, &r.tenant, &r.grace); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	moved := 0
	for _, r := range all {
		rep, err := m.Run(ctx, r.tenant, r.inst, time.Duration(r.grace)*time.Second)
		if err != nil {
			return moved, err
		}
		if _, err := m.Shred(ctx, r.tenant, r.inst); err != nil {
			return moved, err
		}
		moved += rep.Credentials.Imported + rep.DocumentClaims + rep.SourceDocuments + rep.BlockVersions
	}
	return moved, nil
}

// Shred destroys uKYC's copy of every record of an institution whose move is
// complete and whose grace is over (Phase 2B step 13). The institution's copy
// is read back and checked against the recorded digest first; only then is
// uKYC's destroyed — an encrypted copy by destroying its data key, so the
// ciphertext left in append-only rows is unreadable for good; a document's
// raw material by purging it; a credential's plaintext bytes by removing them
// (the row then says the institution holds it). A record that cannot be
// destroyed — a document under legal hold — stays SHRED_ELIGIBLE with the
// reason. Reads of a shredded record go to the institution's node.
func (m *Migrator) Shred(ctx context.Context, tenantID, institutionID uuid.UUID) (int, error) {
	rows, err := m.db.Query(ctx, `SELECT object_kind, object_id, source_digest FROM custody_migrations
		WHERE institution_id = $1 AND state = 'SHRED_ELIGIBLE' ORDER BY object_kind, object_id`, institutionID)
	if err != nil {
		return 0, err
	}
	type eligible struct {
		kind, id string
		digest   []byte
	}
	var all []eligible
	for rows.Next() {
		var e eligible
		if err := rows.Scan(&e.kind, &e.id, &e.digest); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	shredded := 0
	for _, e := range all {
		err := m.shredOne(ctx, tenantID, institutionID, e.kind, e.id, e.digest)
		if err != nil {
			_, _ = m.db.Exec(ctx, `UPDATE custody_migrations SET last_error = $4
				WHERE institution_id = $1 AND object_kind = $2 AND object_id = $3`, institutionID, e.kind, e.id,
				"shred: "+err.Error())
			continue
		}
		if _, err := m.db.Exec(ctx, `UPDATE custody_migrations SET state = 'SHREDDED', shredded_at = now(), last_error = NULL
			WHERE institution_id = $1 AND object_kind = $2 AND object_id = $3 AND state = 'SHRED_ELIGIBLE'`,
			institutionID, e.kind, e.id); err != nil {
			return shredded, err
		}
		shredded++
	}
	return shredded, nil
}

func (m *Migrator) shredOne(ctx context.Context, tenantID, inst uuid.UUID, kind, id string, digest []byte) error {
	// The institution's copy first: never destroy ours on the strength of a
	// copy that is not there.
	storeKind := map[string]institution.Kind{"credential": institution.KindCredential,
		objectDocumentClaims: institution.KindDocumentClaims, objectSourceDocument: institution.KindSourceDocument,
		objectBlockClaims: institution.KindBlockClaims}[kind]
	if storeKind == "" {
		return fmt.Errorf("unknown object kind %q", kind)
	}
	held, err := m.store.Get(ctx, inst, storeKind, id)
	if err != nil {
		return fmt.Errorf("the institution's copy: %w", err)
	}
	body := held
	if kind == "credential" || kind == objectSourceDocument {
		body = institution.SignedBytesOf(held)
	}
	if sum := sha256.Sum256(body); !bytes.Equal(sum[:], digest) {
		return errors.New("the institution's copy does not match the recorded digest")
	}

	destroyKey := func(query string, args ...any) error {
		tag, err := m.db.Exec(ctx, `UPDATE wrapped_deks SET destroyed_at = now(), wrapped_key = ''::bytea
			WHERE destroyed_at IS NULL AND dek_id = (`+query+`)`, args...)
		if err == nil && tag.RowsAffected() == 0 {
			var destroyed bool
			if err := m.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM wrapped_deks WHERE destroyed_at IS NOT NULL
				AND dek_id = (`+query+`))`, args...).Scan(&destroyed); err != nil {
				return err
			}
			if !destroyed {
				return errors.New("no data key to destroy")
			}
		}
		return err
	}
	switch kind {
	case objectDocumentClaims:
		return destroyKey(`SELECT claims_dek_id FROM ovd_records WHERE ovd_id = $1::uuid AND institution_id = $2`, id, inst)
	case objectBlockClaims:
		blockPart, versionPart, _ := strings.Cut(id, ":")
		return destroyKey(`SELECT claims_dek_id FROM identity_block_versions
			WHERE block_id = $1::uuid AND version_no = $2::int AND institution_id = $3`, blockPart, versionPart, inst)
	case objectSourceDocument:
		var material uuid.UUID
		var state string
		if err := m.db.QueryRow(ctx, `SELECT m.material_id, m.state FROM ovd_records o
			JOIN raw_document_materials m ON m.material_id = o.material_id WHERE o.ovd_id = $1::uuid AND o.institution_id = $2`,
			id, inst).Scan(&material, &state); err != nil {
			return fmt.Errorf("the document's material: %w", err)
		}
		if state == string(ovd.MaterialPurged) {
			return nil
		}
		if state != string(ovd.MaterialPurgePending) {
			if err := m.materials.SchedulePurge(ctx, tenantID, material, "custody-shred:"+id); err != nil {
				return err
			}
		}
		return m.materials.Purge(ctx, tenantID, material, "custody-shred-purge:"+id)
	default: // credential
		var cred credential.HeldCredential
		if err := json.Unmarshal(held, &cred); err != nil {
			return err
		}
		names, err := credential.ClaimNames(cred.SignedBytes)
		if err != nil {
			return err
		}
		// The job first, keeping the claim names a KYC change needs, then the
		// credential: never a credential with neither bytes nor names.
		if _, err := m.db.Exec(ctx, `UPDATE issuance_jobs SET signing_object = NULL, signature = NULL, claim_names = $2,
			handed_off_at = now() WHERE issuance_job_id = (SELECT issuance_job_id FROM credentials WHERE credential_id = $1::uuid)
			AND handed_off_at IS NULL`, id, names); err != nil {
			return fmt.Errorf("the issuance job: %w", err)
		}
		_, err = m.db.Exec(ctx, `UPDATE credentials SET signed_bytes = NULL, custody_mode = 'INSTITUTION'
			WHERE credential_id = $1::uuid AND institution_id = $2 AND custody_mode = 'PLATFORM_LEGACY'`, id, inst)
		return err
	}
}
