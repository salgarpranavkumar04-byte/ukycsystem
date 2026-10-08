package credential

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/portable"
)

// Institution custody of credentials (Phase 2B step 7, ADR-028).
//
// The issuer holds its credentials: the signed bytes, the signature, the
// receipt and the openings. uKYC keeps the digest, key, receipt position,
// status and lineage — enough to log, revoke and route, nothing to hand out.

// Custody modes, as the database names them.
const (
	CustodyPlatform    = "PLATFORM_LEGACY"
	CustodyInstitution = "INSTITUTION"
)

// WithCustody returns an issuer that hands new credentials to the institution.
func (is *Issuer) WithCustody(store institution.Store) *Issuer {
	out := *is
	out.custody = store
	return &out
}

// HeldCredential is a signed credential as its issuer holds it.
type HeldCredential struct {
	SignedBytes []byte        `json:"signed_bytes"`
	Signature   []byte        `json:"signature"`
	KeyID       string        `json:"key_id"`
	Receipt     StoredReceipt `json:"receipt"`
}

func (is *Issuer) putOpenings(ctx context.Context, j job, credentialID string, openings Disclosures) error {
	raw, err := json.Marshal(openings)
	if err != nil {
		return fmt.Errorf("credential: encode the openings: %w", err)
	}
	return is.custody.Put(ctx, j.institution, institution.KindCredentialOpenings, credentialID, raw)
}

func (is *Issuer) putCredential(ctx context.Context, j job, receipt StoredReceipt) error {
	raw, err := json.Marshal(HeldCredential{SignedBytes: j.signingObject, Signature: j.signature, KeyID: j.keyID, Receipt: receipt})
	if err != nil {
		return fmt.Errorf("credential: encode the credential: %w", err)
	}
	return is.custody.Put(ctx, j.institution, institution.KindCredential, j.credentialID.String(), raw)
}

// HeldAttestation is a verification attestation as its institution holds it.
type HeldAttestation struct {
	SignedBytes []byte `json:"signed_bytes"`
	Signature   []byte `json:"signature"`
	KeyID       string `json:"key_id"`
}

// attest has the institution's own agent sign that it verified the exact
// government-signed document this credential was issued on (ADR-030), checks
// the signature against the registry's key, and hands the attestation to the
// institution. It returns the attestation's digest, which is all uKYC keeps.
func (is *Issuer) attest(ctx context.Context, j job) ([]byte, error) {
	var docDigest []byte
	var docKey string
	if err := is.db.QueryRow(ctx, `
		SELECT o.source_document_digest, o.document_issuer_key_id
		  FROM credential_documents cd JOIN ovd_records o ON o.ovd_id = cd.ovd_id
		 WHERE cd.issuance_job_id = $1 AND o.source_document_digest IS NOT NULL
		 ORDER BY o.verified_at NULLS LAST, o.ovd_id LIMIT 1`, j.id).Scan(&docDigest, &docKey); err != nil {
		return nil, fmt.Errorf("credential: read the verified document: %w", err)
	}
	var obj struct {
		Payload portable.Payload `json:"payload"`
	}
	if err := json.Unmarshal(j.signingObject, &obj); err != nil {
		return nil, fmt.Errorf("credential: read the credential payload: %w", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	credDigest := sha256.Sum256(j.signingObject)
	payload := portable.VerificationAttestationPayload{
		AttestationID:       uuid.NewSHA1(attestationSpace, []byte(j.id.String())).String(),
		IssuerInstitutionID: j.institution.String(), VerificationID: j.decision.String(),
		CredentialID: j.credentialID.String(), CredentialDigest: b64(credDigest[:]), DocumentDigest: b64(docDigest),
		DocumentIssuerKeyID: docKey, Result: "VERIFIED", AssuranceLevel: obj.Payload.Assurance.OverallLevel,
		PolicyVersion: j.policyVersion, VerifiedAt: obj.Payload.IssuedAt, Environment: obj.Payload.Environment,
	}
	if _, err := time.Parse(time.RFC3339Nano, payload.VerifiedAt); err != nil {
		payload.VerifiedAt = time.Now().UTC().Format(time.RFC3339)
	}
	signed, err := signing.Build(signing.CtxVerificationAttestation, signing.Header{
		Typ: portable.VerificationAttestationHeaderType, IssuerInstitutionID: j.institution.String(), KeyID: j.keyID,
		Alg: signing.Ed25519}, payload)
	if err != nil {
		return nil, fmt.Errorf("credential: build the attestation: %w", err)
	}
	sig, err := is.signers.Sign(ctx, j.institution, j.keyID, signed, j.id.String()+":attestation")
	if err != nil {
		return nil, fmt.Errorf("credential: the agent did not sign the attestation: %w", err)
	}
	key, err := trust.LoadKey(ctx, is.db, is.opts.RegistryID, j.keyID)
	if err != nil {
		return nil, err
	}
	pub, err := key.Signing()
	if err != nil {
		return nil, err
	}
	if _, err := signing.Verify(signing.Key{KeyID: key.KeyID, Purpose: key.Purpose, Algorithm: signing.Ed25519, Public: pub},
		signing.CtxVerificationAttestation, signed, sig.Bytes); err != nil {
		return nil, fmt.Errorf("credential: the attestation does not verify under %s: %w", key.KeyID, err)
	}
	raw, err := json.Marshal(HeldAttestation{SignedBytes: signed, Signature: sig.Bytes, KeyID: j.keyID})
	if err != nil {
		return nil, err
	}
	if err := is.custody.Put(ctx, j.institution, institution.KindAttestation, j.credentialID.String(), raw); err != nil {
		return nil, fmt.Errorf("credential: hand the attestation to the institution: %w", err)
	}
	digest := sha256.Sum256(signed)
	return digest[:], nil
}

var attestationSpace = uuid.MustParse("8a1c4e2f-6b3d-4f5a-9c7e-0d1b2a3c4d5e")

// ClaimNames are the claims a credential states, read from its own signed
// bytes: names only — the bytes carry commitments, never values.
func ClaimNames(signed []byte) ([]string, error) {
	var obj signing.Object
	if err := portable.Strict(signed, &obj); err != nil {
		return nil, fmt.Errorf("credential: read a credential's signed bytes: %w", err)
	}
	p, err := portable.ParsePayload(obj.Payload)
	if err != nil {
		return nil, fmt.Errorf("credential: read a credential's payload: %w", err)
	}
	names := make([]string, 0, len(p.Assurance.Claims))
	for _, claim := range p.Assurance.Claims {
		names = append(names, claim.Name)
	}
	return names, nil
}
