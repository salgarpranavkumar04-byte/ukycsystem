package credential

import (
	"context"
	"encoding/json"
	"fmt"

	"ukyc/services/api-gateway/internal/institution"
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
