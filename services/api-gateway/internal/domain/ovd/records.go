package ovd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Source types from §12.2.
const (
	SourceSignedPull     = "SIGNED_SOURCE_PULL"
	SourceCustomerUpload = "CUSTOMER_UPLOAD"
)

// ContentTypeSourceDocument is how a staged signed document is labelled.
const ContentTypeSourceDocument = "application/vnd.ukyc.source-document+json"

// recordObjectType names OVD records in AADs and unwrap authorizations.
const recordObjectType = "ovd_record"

// Records receives documents and moves their verification state.
type Records struct {
	app       *applier.Applier
	db        DB
	keys      keyprovider.KeyProvider
	digests   *digest.Keyring
	materials *Materials
	actorID   string
	// custody, when set, is where new documents go (Phase 2B, ADR-028).
	custody institution.Store
}

// NewRecords builds the service.
func NewRecords(app *applier.Applier, db DB, keys keyprovider.KeyProvider, digests *digest.Keyring, materials *Materials, actorID string) (*Records, error) {
	if app == nil || db == nil || keys == nil || digests == nil || materials == nil {
		return nil, errors.New("ovd: records need an applier, a database, a key provider, a keyring and materials")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("ovd: records need a service identity")
	}
	return &Records{app: app, db: db, keys: keys, digests: digests, materials: materials, actorID: actorID}, nil
}

// ReceiveRequest describes a document arriving from a signed source.
type ReceiveRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	// SourceRef is what the source called the document. Receipt is idempotent
	// on (session, source ref).
	SourceRef string
	// SourceProviderClass is the class of the source. It is carried onto every
	// evidence record derived from this document.
	SourceProviderClass verification.ProviderClass
	DocumentIssuerID    string
	Document            SourceDocument
	CommandID           string
}

// Receive stores a document: its bytes as encrypted raw material, its claims as
// an encrypted envelope on the record.
//
// Claims are read strictly but not believed. The record starts RECEIVED, and
// only the verification checks can move it to VERIFIED; the state, not the
// presence of claims, is what says whether they are trustworthy.
func (r *Records) Receive(ctx context.Context, req ReceiveRequest) (uuid.UUID, error) {
	if strings.TrimSpace(req.SourceRef) == "" || strings.TrimSpace(req.DocumentIssuerID) == "" {
		return uuid.Nil, errors.New("ovd: a signed document needs a source reference and an issuer")
	}

	claims, err := ParseClaims(req.Document)
	if err != nil {
		return uuid.Nil, err
	}
	if r.custody != nil {
		return r.receiveIntoInstitution(ctx, req, claims)
	}

	wire, err := json.Marshal(req.Document)
	if err != nil {
		return uuid.Nil, fmt.Errorf("ovd: encode document: %w", err)
	}
	materialID, err := r.materials.Stage(ctx, StageRequest{
		TenantID: req.TenantID, InstitutionID: req.InstitutionID, SessionID: req.SessionID,
		ContentType: ContentTypeSourceDocument, Content: bytes.NewReader(wire),
		CommandID: req.CommandID + ":material",
	})
	if err != nil {
		return uuid.Nil, err
	}

	ovdID := uuid.Must(uuid.NewV7())
	dekID := "dek_" + uuid.NewString()

	canonicalClaims, err := canonjson.Marshal(claims)
	if err != nil {
		return uuid.Nil, fmt.Errorf("ovd: canonicalise claims: %w", err)
	}
	dek, err := envelope.NewDEK()
	if err != nil {
		return uuid.Nil, err
	}
	defer zero(dek)

	sealed, err := envelope.Seal(dek, claimsAAD(req.TenantID, req.InstitutionID, ovdID, dekID), canonicalClaims)
	if err != nil {
		return uuid.Nil, fmt.Errorf("ovd: encrypt claims: %w", err)
	}
	sealedBytes, err := sealed.Encode()
	if err != nil {
		return uuid.Nil, err
	}
	wrapped, err := r.keys.WrapDEK(ctx, req.InstitutionID.String(), keyprovider.PurposePII, dekID, dek)
	if err != nil {
		return uuid.Nil, fmt.Errorf("ovd: wrap claims key: %w", err)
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

	// What the government signed, as anyone holding the document can
	// recompute it — unlike the material's keyed digest, which only the
	// platform can (ADR-027).
	sourceDigest := sha256.Sum256(req.Document.SignedBytes)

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
					"source_type": SourceSignedPull, "material_id": materialID.String(),
				},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
				if err := insertWrappedDEK(ctx, tx, req.InstitutionID, wrapped); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `
					INSERT INTO ovd_records (ovd_id, tenant_id, institution_id, session_id, source_type,
						source_provider_class, document_type, document_issuer_id, source_ref,
						normalised_claims_ct, claims_dek_id, claim_names,
						document_number_masked, document_number_index, document_number_index_key_version,
						document_expiry, material_id, state, source_document_digest, document_issuer_key_id)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
					ovdID, req.TenantID, req.InstitutionID, req.SessionID, SourceSignedPull,
					string(req.SourceProviderClass), claims.DocumentType, req.DocumentIssuerID, req.SourceRef,
					sealedBytes, dekID, claims.Names(),
					masked, index, indexVersion, expiry, materialID, string(state), sourceDigest[:], req.Document.KeyID)
				return err
			},
		})
		created = res.AggregateID
		return err
	})
	if err != nil {
		return uuid.Nil, err
	}
	return created, nil
}

// ReadClaims decrypts a record's claims under an explicit purpose of use.
func (r *Records) ReadClaims(ctx context.Context, tenantID, ovdID uuid.UUID, authz keyprovider.DecryptAuthorization) (Claims, error) {
	if mode, inst, err := r.institutionRecord(ctx, tenantID, ovdID); err != nil {
		return Claims{}, err
	} else if mode == CustodyInstitution || r.shredded(ctx, inst, ovdID) {
		return r.claimsFromInstitution(ctx, inst, ovdID)
	}
	var (
		institutionID uuid.UUID
		sealedBytes   []byte
		wrapped       keyprovider.WrappedDEK
		purpose       string
	)
	err := r.db.QueryRow(ctx, `
		SELECT o.institution_id, o.normalised_claims_ct,
		       w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
		  FROM ovd_records o JOIN wrapped_deks w ON w.dek_id = o.claims_dek_id
		 WHERE o.ovd_id = $1 AND o.tenant_id = $2`, ovdID, tenantID).
		Scan(&institutionID, &sealedBytes, &wrapped.DEKID, &wrapped.OwnerInstitutionID, &purpose,
			&wrapped.KEKID, &wrapped.KEKVersion, &wrapped.WrapNonce, &wrapped.WrappedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Claims{}, fsm.NotFound("document %s does not exist", ovdID)
	}
	if err != nil {
		return Claims{}, fmt.Errorf("ovd: load claims: %w", err)
	}
	wrapped.Purpose = keyprovider.KEKPurpose(purpose)

	authz.TenantID = tenantID.String()
	authz.ObjectType = recordObjectType
	authz.ObjectID = ovdID.String()

	dek, err := r.keys.UnwrapDEK(ctx, wrapped, authz)
	if err != nil {
		return Claims{}, err
	}
	defer zero(dek)

	sealed, err := envelope.Decode(sealedBytes)
	if err != nil {
		return Claims{}, err
	}
	plaintext, err := envelope.Open(dek, claimsAAD(tenantID, institutionID, ovdID, wrapped.DEKID), sealed)
	if err != nil {
		return Claims{}, fmt.Errorf("ovd: decrypt claims: %w", err)
	}
	var claims Claims
	if err := json.Unmarshal(plaintext, &claims); err != nil {
		return Claims{}, fmt.Errorf("ovd: decode claims: %w", err)
	}
	return claims, nil
}

// StartVerification moves a received document into verification.
func (r *Records) StartVerification(ctx context.Context, tenantID, ovdID uuid.UUID, commandID string) error {
	return r.apply(ctx, tenantID, ovdID, TriggerStartVerify, commandID, nil)
}

// MarkVerified records that every document gate passed.
func (r *Records) MarkVerified(ctx context.Context, tenantID, ovdID uuid.UUID, commandID string) error {
	return r.apply(ctx, tenantID, ovdID, TriggerVerified, commandID, map[string]any{"verified_at": applier.Now})
}

// MarkRejected records that a document gate failed.
func (r *Records) MarkRejected(ctx context.Context, tenantID, ovdID uuid.UUID, commandID string) error {
	return r.apply(ctx, tenantID, ovdID, TriggerRejected, commandID, nil)
}

// MarkInconclusive records that required evidence stayed UNKNOWN.
func (r *Records) MarkInconclusive(ctx context.Context, tenantID, ovdID uuid.UUID, commandID string) error {
	return r.apply(ctx, tenantID, ovdID, TriggerInconclusive, commandID, nil)
}

func (r *Records) apply(ctx context.Context, tenantID, ovdID uuid.UUID, trigger fsm.Trigger, commandID string, cols map[string]any) error {
	_, err := applier.Apply(ctx, r.app, applier.Change[State]{
		Machine: RecordMachine, Table: "ovd_records", IDColumn: "ovd_id",
		ID: ovdID, TenantID: tenantID, Columns: cols,
		Command: applier.Command{
			Trigger: trigger, Actor: applier.Actor{Kind: fsm.ActorService, ID: r.actorID}, CommandID: commandID,
		},
	})
	return err
}

func claimsAAD(tenantID, institutionID, ovdID uuid.UUID, dekID string) envelope.DataAAD {
	return envelope.DataAAD{
		TenantID: tenantID.String(), InstitutionID: institutionID.String(),
		ObjectType: recordObjectType, ObjectID: ovdID.String(),
		Field: "normalised_claims", SchemaVersion: 1, DEKID: dekID,
	}
}

// normaliseNumber strips separators and upper-cases, so the same number typed
// two ways indexes the same.
func normaliseNumber(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if r == ' ' || r == '-' || r == '/' || r == '.' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func lastRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return string(runes[len(runes)-n:])
}
