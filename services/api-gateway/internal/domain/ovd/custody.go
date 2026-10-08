package ovd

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
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Institution custody of documents (Phase 2B step 4, ADR-028).
//
// /ovd-sources still pulls the government-signed document — that is the
// initial KYC path the product owner kept. What changes is where it goes: to
// the institution's store, with its normalised claims. uKYC keeps the record's
// metadata, the SHA-256 of what the government signed and the key that signed
// it, the keyed document-number index, and nothing it would need a key to read.

// Custody modes.
const (
	CustodyPlatform    = "PLATFORM_LEGACY"
	CustodyInstitution = "INSTITUTION"
)

// WithCustody returns records that hand new documents to institutions.
func (r *Records) WithCustody(store institution.Store) *Records {
	out := *r
	out.custody = store
	return &out
}

// InstitutionCustody reports whether new documents go to institutions.
func (r *Records) InstitutionCustody() bool { return r.custody != nil }

func (r *Records) receiveIntoInstitution(ctx context.Context, req ReceiveRequest, claims Claims) (uuid.UUID, error) {
	canonicalClaims, err := canonjson.Marshal(claims)
	if err != nil {
		return uuid.Nil, fmt.Errorf("ovd: canonicalise claims: %w", err)
	}
	wire, err := json.Marshal(req.Document)
	if err != nil {
		return uuid.Nil, fmt.Errorf("ovd: encode document: %w", err)
	}
	expiry, err := claims.Expiry()
	if err != nil {
		return uuid.Nil, err
	}
	var (
		index        []byte
		indexVersion *int
		masked       *string
	)
	if normalised := normaliseNumber(claims.DocumentNumber); normalised != "" {
		idx, v, err := r.digests.Index(req.InstitutionID.String(), "document_number:"+claims.DocumentType, []byte(normalised))
		if err != nil {
			return uuid.Nil, err
		}
		index, indexVersion = idx, &v
		m := lastRunes(normalised, 4)
		masked = &m
	}
	sourceDigest := sha256.Sum256(req.Document.SignedBytes)

	// The id is derived from the command, so a retried receipt reaches the
	// same objects in the institution's store rather than leaving orphans.
	ovdID := uuid.NewSHA1(custodySpace, []byte(req.TenantID.String()+"|"+req.CommandID))
	if err := r.custody.Put(ctx, req.InstitutionID, institution.KindSourceDocument, ovdID.String(), wire); err != nil {
		return uuid.Nil, fmt.Errorf("ovd: hand the document to the institution: %w", err)
	}
	if err := r.custody.Put(ctx, req.InstitutionID, institution.KindDocumentClaims, ovdID.String(), canonicalClaims); err != nil {
		return uuid.Nil, fmt.Errorf("ovd: hand the claims to the institution: %w", err)
	}

	var created uuid.UUID
	err = r.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, applier.Creation[State]{
			Machine: RecordMachine, Table: "ovd_records", IDColumn: "ovd_id",
			ID: ovdID, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Command: applier.Command{
				Trigger: TriggerReceive, Actor: applier.Actor{Kind: fsm.ActorService, ID: r.actorID},
				CommandID: req.CommandID,
				Payload: map[string]any{
					"session_id": req.SessionID.String(), "document_type": claims.DocumentType,
					"source_type": SourceSignedPull, "custody": CustodyInstitution,
				},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO ovd_records (ovd_id, tenant_id, institution_id, session_id, source_type,
						source_provider_class, document_type, document_issuer_id, source_ref, claim_names,
						document_number_masked, document_number_index, document_number_index_key_version,
						document_expiry, state, source_document_digest, document_issuer_key_id, custody_mode)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
					ovdID, req.TenantID, req.InstitutionID, req.SessionID, SourceSignedPull,
					string(req.SourceProviderClass), claims.DocumentType, req.DocumentIssuerID, req.SourceRef,
					claims.Names(), masked, index, indexVersion, expiry, string(state), sourceDigest[:],
					req.Document.KeyID, CustodyInstitution)
				return err
			},
		})
		created = res.AggregateID
		return err
	})
	return created, err
}

var custodySpace = uuid.MustParse("3b8f6a52-7c1d-4e0a-9b2f-5d6e7f8091a2")

// institutionRecord is a record's custody and owner.
func (r *Records) institutionRecord(ctx context.Context, tenantID, ovdID uuid.UUID) (string, uuid.UUID, error) {
	var mode string
	var inst uuid.UUID
	err := r.db.QueryRow(ctx, `SELECT custody_mode, institution_id FROM ovd_records WHERE ovd_id = $1 AND tenant_id = $2`,
		ovdID, tenantID).Scan(&mode, &inst)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", uuid.Nil, fsm.NotFound("document %s does not exist", ovdID)
	}
	return mode, inst, err
}

func (r *Records) claimsFromInstitution(ctx context.Context, institutionID, ovdID uuid.UUID) (Claims, error) {
	if r.custody == nil {
		return Claims{}, errors.New("ovd: this document is in institution custody and no institution store is configured")
	}
	raw, err := r.custody.Get(ctx, institutionID, institution.KindDocumentClaims, ovdID.String())
	if err != nil {
		return Claims{}, fmt.Errorf("ovd: read claims from the institution: %w", err)
	}
	var c Claims
	if err := json.Unmarshal(raw, &c); err != nil {
		return Claims{}, fmt.Errorf("ovd: decode claims: %w", err)
	}
	return c, nil
}

// shredded reports whether a legacy record's claims were moved to its
// institution and uKYC's copy destroyed (Phase 2B step 13): its institution
// holds the verified copy now.
func (r *Records) shredded(ctx context.Context, institutionID, ovdID uuid.UUID) bool {
	var done bool
	_ = r.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM custody_migrations WHERE institution_id = $1
		AND object_kind = 'document_claims' AND object_id = $2 AND state = 'SHREDDED')`, institutionID, ovdID.String()).Scan(&done)
	return done
}
