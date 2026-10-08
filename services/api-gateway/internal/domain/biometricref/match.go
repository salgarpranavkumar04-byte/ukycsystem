package biometricref

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
)

// Matching a holder against the issuer's reference (docs/phase-1/04 §18.1).
//
// The template is opened for one comparison, inside the platform, under the
// HOLDER_MATCH purpose of use and the issuer's own biometric key. The unwrap is
// recorded in the issuer's audit chain; who asked for the match — which relying
// institution, which transfer — is the platform's record alone, so an issuer
// cannot learn where its customer went.

// ErrReferenceUnavailable is a credential whose holder reference cannot be
// matched against: never enrolled, no longer ACTIVE, or destroyed. It is an
// outcome, not an outage: the transfer records HOLDER_MATCH UNKNOWN and ends
// INCONCLUSIVE, and the holder is told to refresh with their bank.
var ErrReferenceUnavailable = errors.New("biometricref: this credential has no reference to match against")

// Material is an unwrapped template, for one 1:1 comparison. It is never
// stored, never logged, and never leaves the platform.
type Material struct {
	ReferenceID uuid.UUID
	Template    []byte
	Format      string
	QualityPPM  int
	// ModelID and ModelVersion are the extractor that produced the template: a
	// match is only meaningful between a probe and a template of the same
	// extractor family.
	ModelID      string
	ModelVersion string
}

// Zero wipes the template. The caller defers it: a plaintext template in a
// heap dump is the whole of what the reference protects.
func (m *Material) Zero() { zero(m.Template) }

// ForCredential opens the reference a credential is bound to, for one match
// against the holder presenting it. basisRef names what makes the match lawful
// — the transfer session — and is recorded with the unwrap.
func (r *References) ForCredential(ctx context.Context, credentialID uuid.UUID, basisRef string) (Material, error) {
	var (
		m             Material
		tenantID      uuid.UUID
		institutionID uuid.UUID
		state         string
		sealedBytes   []byte
		purpose       string
		wrapped       keyprovider.WrappedDEK
	)
	err := r.db.QueryRow(ctx, `
		SELECT b.reference_id, b.tenant_id, b.institution_id, b.state, b.template_ct, b.template_format,
		       b.template_quality_ppm, b.extractor_model_id, b.extractor_model_version,
		       w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
		  FROM credentials c
		  JOIN holder_biometric_references b ON b.reference_id = c.holder_reference_id
		  JOIN wrapped_deks w ON w.dek_id = b.template_dek_id
		 WHERE c.credential_id = $1`, credentialID).
		Scan(&m.ReferenceID, &tenantID, &institutionID, &state, &sealedBytes, &m.Format, &m.QualityPPM,
			&m.ModelID, &m.ModelVersion, &wrapped.DEKID, &wrapped.OwnerInstitutionID, &purpose,
			&wrapped.KEKID, &wrapped.KEKVersion, &wrapped.WrapNonce, &wrapped.WrappedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Material{}, ErrReferenceUnavailable
	}
	if err != nil {
		return Material{}, fmt.Errorf("biometricref: load the reference: %w", err)
	}
	if State(state) != StateActive {
		// Suspended, expired, revoked or destroyed: there is nothing to match
		// against, and saying which is not the relier's business.
		return Material{}, ErrReferenceUnavailable
	}
	wrapped.Purpose = keyprovider.KEKPurpose(purpose)

	dek, err := r.keys.UnwrapDEK(ctx, wrapped, keyprovider.DecryptAuthorization{
		TenantID: tenantID.String(), Principal: r.actorID, PrincipalKind: keyprovider.KindService,
		InstitutionID: institutionID.String(), PurposeOfUse: keyprovider.UseHolderMatch,
		ObjectType: objectType, ObjectID: m.ReferenceID.String(), BasisRef: basisRef,
	})
	if err != nil {
		return Material{}, err
	}
	defer zero(dek)

	sealed, err := envelope.Decode(sealedBytes)
	if err != nil {
		return Material{}, err
	}
	template, err := envelope.Open(dek, templateAAD(tenantID, institutionID, m.ReferenceID, wrapped.DEKID), sealed)
	if err != nil {
		return Material{}, fmt.Errorf("biometricref: decrypt the template: %w", err)
	}
	m.Template = template
	return m, nil
}
