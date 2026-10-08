// Package institution is uKYC's boundary with the institutions that hold their
// customers' KYC data (Phase 2B, ADR-028).
//
// In institution custody uKYC stores no raw document, claim value or full
// credential. It hands them to the institution's own store through this
// interface, reads them back only briefly — while verifying, activating a block
// or assembling a credential — and keeps references, digests and commitments.
// At reuse the release of a credential is the institution's act, not ours: the
// store checks uKYC's signed authorization and seals the package to the relier,
// so what passes through uKYC is ciphertext.
//
// The domain depends on Store only. Mock keeps each institution's vault in
// memory, apart from every other's; a node reached over mTLS implements the
// same interface.
package institution

import (
	"context"
	"crypto/ed25519"
	"errors"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/portable"
)

// Kind is a class of object an institution holds.
type Kind string

// What institutions hold.
const (
	// KindSourceDocument is a government-signed document, exactly as signed.
	KindSourceDocument Kind = "source_document"
	// KindDocumentClaims are a document's normalised claims.
	KindDocumentClaims Kind = "document_claims"
	// KindBlockClaims are the claims of one identity block version.
	KindBlockClaims Kind = "block_claims"
	// KindCredential is a signed credential: bytes, signature and receipt.
	KindCredential Kind = "credential"
	// KindCredentialOpenings are a credential's claim, document and evidence
	// openings — the values and salts.
	KindCredentialOpenings Kind = "credential_openings"
	// KindAttestation is the institution's signed verification attestation,
	// keyed by credential id.
	KindAttestation Kind = "verification_attestation"
	// KindCapture is a short video the institution recorded, kept in its own
	// capture storage.
	KindCapture Kind = "capture"
)

// Kinds are every kind an institution holds.
func Kinds() []Kind {
	return []Kind{KindSourceDocument, KindDocumentClaims, KindBlockClaims, KindCredential, KindCredentialOpenings,
		KindAttestation, KindCapture}
}

// ErrNotFound means the institution holds no such object.
var ErrNotFound = errors.New("institution: no such object")

// Store is an institution's storage, as uKYC reaches it.
type Store interface {
	// Put stores an object under the institution's own control. Storing the
	// same id twice with the same bytes is the same answer.
	Put(ctx context.Context, institutionID uuid.UUID, kind Kind, id string, value []byte) error
	// Get reads an object back, for uKYC's brief use under the institution's
	// authority.
	Get(ctx context.Context, institutionID uuid.UUID, kind Kind, id string) ([]byte, error)
	// Release is the institution releasing a credential to a relier under
	// uKYC's signed authorization: the signed credential, its receipt and only
	// the authorized openings, sealed to the relier's one-time key.
	Release(ctx context.Context, institutionID uuid.UUID, auth SignedAuthorization) (hpke.Package, error)
	// FetchCapture reads one of the institution's own captures through a
	// short-lived, single-use read grant the institution issues: uKYC reads the
	// video once, for a presence check, and keeps none of it.
	FetchCapture(ctx context.Context, institutionID uuid.UUID, captureRef string) ([]byte, error)
}

// ErrUnavailable means the institution's node could not be reached.
var ErrUnavailable = errors.New("institution: the institution's node is unavailable")

// Authorization is what uKYC asks an institution to release. It names the
// relier's one-time key, never the relier.
type Authorization = portable.ReleaseAuthorizationPayload

// SignedAuthorization is an authorization as uKYC signed it: a signing object
// under CtxReleaseAuthorization and its detached signature, by the platform's
// presentation_binding key.
type SignedAuthorization struct {
	Signed    []byte `json:"signed"`
	Signature []byte `json:"signature"`
}

// Released is the plaintext an institution seals to the relier: the exact
// government-signed document it verified, its signed attestation of that
// verification, the signed credential and only the authorized openings.
type Released struct {
	SourceDocument []byte `json:"source_document"`
	Attestation    []byte `json:"attestation"`
	Credential     []byte `json:"credential"`
	Openings       []byte `json:"openings"`
}

// AuthorizationKey is the uKYC key an institution checks authorizations
// against: the root-certified presentation_binding key, as the registry
// carries it.
type AuthorizationKey struct {
	KeyID  string
	Public ed25519.PublicKey
}
