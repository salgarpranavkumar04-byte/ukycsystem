package identityblock

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/institution"
)

// The identity block as an anchor (Phase 2B step 6, ADR-029).
//
// In institution custody a block version holds no claim value. The values go
// to the institution's store; the version keeps the claim names and keyed
// fingerprints, the references to its documents and evidence, the SHA-256 of
// each government-signed document, and version_digest over all of them — the
// anchor commitment a credential carries and the registry covers.

// Custody modes, as the database names them.
const (
	CustodyPlatform    = "PLATFORM_LEGACY"
	CustodyInstitution = "INSTITUTION"
)

// WithCustody returns blocks whose new versions hand their claims to the
// institution.
func (b *Blocks) WithCustody(store institution.Store) *Blocks {
	out := *b
	out.custody = store
	return &out
}

func blockClaimsID(blockID uuid.UUID, versionNo int) string {
	return fmt.Sprintf("%s:%d", blockID, versionNo)
}

// putClaims hands a version's claims to the institution, before the version is
// written: a crash between the two leaves an object the institution holds and
// nothing points at, never a version whose claims are nowhere.
func (b *Blocks) putClaims(ctx context.Context, req VersionRequest, claims Claims, versionNo int) error {
	plaintext, err := canonjson.Marshal(claims)
	if err != nil {
		return fmt.Errorf("identityblock: canonicalise claims: %w", err)
	}
	return b.custody.Put(ctx, req.InstitutionID, institution.KindBlockClaims, blockClaimsID(req.BlockID, versionNo), plaintext)
}

// anchorBody is what a version's digest covers.
type anchorBody struct {
	Schema           string            `json:"schema"`
	BlockID          string            `json:"block_id"`
	VersionNo        int               `json:"version_no"`
	ClaimNames       []string          `json:"claim_names"`
	Fingerprints     map[string]string `json:"fingerprints"`
	FingerprintKey   int               `json:"fingerprint_key_version"`
	SourceDocuments  []string          `json:"source_document_digests"`
	OVDRecordIDs     []string          `json:"ovd_record_ids"`
	EvidenceIDs      []string          `json:"evidence_ids"`
	SourceDecisionID string            `json:"source_decision_id"`
}

// versionDigest computes the anchor commitment, reading the government
// document digests of the version's documents.
func versionDigest(ctx context.Context, tx pgx.Tx, req VersionRequest, versionNo int, claims Claims,
	f Fingerprints) ([]byte, [][]byte, error) {
	rows, err := tx.Query(ctx, `
		SELECT source_document_digest FROM ovd_records
		 WHERE ovd_id = ANY($1) AND tenant_id = $2 AND source_document_digest IS NOT NULL
		 ORDER BY source_document_digest`, orEmpty(req.OVDRecordIDs), req.TenantID)
	if err != nil {
		return nil, nil, fmt.Errorf("identityblock: read document digests: %w", err)
	}
	var digests [][]byte
	var encoded []string
	for rows.Next() {
		var d []byte
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return nil, nil, err
		}
		digests = append(digests, d)
		encoded = append(encoded, fmt.Sprintf("%x", d))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	fps := f.Values
	if fps == nil {
		fps = map[string]string{}
	}
	body := anchorBody{Schema: "ukyc.block-anchor.v1", BlockID: req.BlockID.String(), VersionNo: versionNo,
		ClaimNames: claims.Names(), Fingerprints: fps, FingerprintKey: f.KeyVersion, SourceDocuments: orStrings(encoded),
		OVDRecordIDs: ids(req.OVDRecordIDs), EvidenceIDs: ids(req.EvidenceIDs), SourceDecisionID: req.DecisionID.String()}
	raw, err := canonjson.Marshal(body)
	if err != nil {
		return nil, nil, fmt.Errorf("identityblock: canonicalise the anchor: %w", err)
	}
	sum := sha256.Sum256(raw)
	return sum[:], digests, nil
}

func ids(in []uuid.UUID) []string {
	out := []string{}
	for _, id := range in {
		out = append(out, id.String())
	}
	return out
}

func orStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// VersionDigest is a version's anchor commitment, empty for a version written
// in platform custody.
func (b *Blocks) VersionDigest(ctx context.Context, tenantID, blockID uuid.UUID, versionNo int) ([]byte, error) {
	var d []byte
	err := b.db.QueryRow(ctx, `
		SELECT version_digest FROM identity_block_versions WHERE block_id = $1 AND version_no = $2 AND tenant_id = $3`,
		blockID, versionNo, tenantID).Scan(&d)
	return d, err
}

func (b *Blocks) claimsFromInstitution(ctx context.Context, institutionID, blockID uuid.UUID, versionNo int) (Claims, error) {
	if b.custody == nil {
		return Claims{}, errors.New("identityblock: this version is in institution custody and no institution store is configured")
	}
	raw, err := b.custody.Get(ctx, institutionID, institution.KindBlockClaims, blockClaimsID(blockID, versionNo))
	if err != nil {
		return Claims{}, fmt.Errorf("identityblock: read claims from the institution: %w", err)
	}
	var c Claims
	if err := json.Unmarshal(raw, &c); err != nil {
		return Claims{}, fmt.Errorf("identityblock: decode claims: %w", err)
	}
	return c, nil
}

// shredded reports whether a legacy version's claims were moved to its
// institution and uKYC's copy destroyed (Phase 2B step 13).
func (b *Blocks) shredded(ctx context.Context, institutionID, blockID uuid.UUID, versionNo int) bool {
	var done bool
	_ = b.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM custody_migrations WHERE institution_id = $1
		AND object_kind = 'block_claims' AND object_id = $2 AND state = 'SHREDDED')`, institutionID,
		blockClaimsID(blockID, versionNo)).Scan(&done)
	return done
}
